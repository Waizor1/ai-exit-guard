using System;
using System.Collections.Generic;
using System.IO;
using System.Reflection;
using System.Text;
using System.Threading;

static class DomainLock {
    const string Begin="# BEGIN AI Exit Guard model hosts", End="# END AI Exit Guard model hosts";
    // Latin-1 provides byte-for-byte preservation for unrelated lines, including an existing UTF-8 BOM.
    static readonly Encoding Raw=Encoding.GetEncoding(28591);
    internal static string[] Names(){
        using(var reader=new StreamReader(Assembly.GetExecutingAssembly().GetManifestResourceStream("guard-hosts"))){
            return reader.ReadToEnd().Split(new[]{'\r','\n'},StringSplitOptions.RemoveEmptyEntries);
        }
    }
    static string Block(string nl,string[] names){
        var rows=new List<string>();rows.Add(Begin);
        foreach(var h in names)rows.Add("127.0.0.2 "+h);
        foreach(var h in names)rows.Add("::ffff:127.0.0.2 "+h);
        rows.Add(End);return String.Join(nl,rows)+nl;
    }
    static bool IsGuardEntryLine(string line){
        string trimmed=line.Trim();
        if(trimmed.Length==0)return false;
        var parts=trimmed.Split((char[])null,StringSplitOptions.RemoveEmptyEntries);
        return parts.Length==2 && (parts[0]=="127.0.0.2" || parts[0]=="::ffff:127.0.0.2" || parts[0]=="::1");
    }
    internal static string Edit(string old,bool enable){
        string nl=old.Contains("\r\n")?"\r\n":"\n", block=Block(nl,Names());
        int i=old.IndexOf(Begin,StringComparison.Ordinal);
        if(i>=0 || old.Contains(End)){
            if(i<0 || (i>0 && old[i-1]!='\n'))throw new InvalidDataException("Изменена секция Guard в hosts.");
            if(old.Substring(i).StartsWith(block,StringComparison.Ordinal)){
                old=old.Remove(i,block.Length);
            }else{
                int endIdx=old.IndexOf(End,i+Begin.Length,StringComparison.Ordinal);
                if(endIdx<0)throw new InvalidDataException("Изменена секция Guard в hosts.");
                int afterEnd=endIdx+End.Length;
                if(afterEnd<old.Length && old[afterEnd]=='\r')afterEnd++;
                if(afterEnd<old.Length && old[afterEnd]=='\n')afterEnd++;
                string existing=old.Substring(i,afterEnd-i);
                var lines=existing.Replace("\r\n","\n").Split(new[]{'\n'},StringSplitOptions.RemoveEmptyEntries);
                if(lines.Length<2 || lines[0]!=Begin || lines[lines.Length-1]!=End)throw new InvalidDataException("Изменена секция Guard в hosts.");
                for(int k=1;k<lines.Length-1;k++){
                    if(!IsGuardEntryLine(lines[k]))throw new InvalidDataException("Изменена секция Guard в hosts.");
                }
                old=old.Remove(i,afterEnd-i);
            }
            if(old.Contains(Begin) || old.Contains(End))throw new InvalidDataException("Повтор секции Guard.");
        }
        if(!enable)return old;
        var names=new HashSet<string>(Names(),StringComparer.OrdinalIgnoreCase);
        foreach(string line in old.Split('\n')){
            var fields=line.Split('#')[0].Split((char[])null,StringSplitOptions.RemoveEmptyEntries);
            for(int k=1;k<fields.Length;k++)if(names.Contains(fields[k].TrimEnd('.')))throw new InvalidDataException("Домен уже настроен вручную в hosts.");
        }
        if(old.Length>0 && !old.EndsWith("\n"))old+="\r\n";
        return old+block;
    }
    internal static string PathName{get{return Path.Combine(Environment.SystemDirectory,@"drivers\etc\hosts");}}
    internal static bool NeedsFlowUpgrade(string old){
        string nl=old.Contains("\r\n")?"\r\n":"\n";
        // Each earlier list ends just before the first host added in the next version.
        string[] names=Names();
        foreach(string firstNewHost in new[]{"flow.google.com","flow.google","labs.google"}){
            int count=Array.IndexOf(names,firstNewHost);
            if(count<=0)continue;
            var previous=new string[count];
            Array.Copy(names,previous,count);
            if((nl+old).Contains(nl+Block(nl,previous)))return true;
        }
        return false;
    }
    internal static bool Enabled(out bool needsUpgrade){
        string old=Raw.GetString(File.ReadAllBytes(PathName));
        bool enabled=Edit(old,false)!=old;
        needsUpgrade=enabled && NeedsFlowUpgrade(old);
        return enabled;
    }
    internal static bool Enabled(){bool ignored;return Enabled(out ignored);}
    internal static void Apply(bool enabled){
        string path=PathName;
        using(var mutex=new Mutex(false,@"Global\AIExitGuardHosts")){
            bool acquired=false;
            try{acquired=mutex.WaitOne(5000);}
            catch(AbandonedMutexException){acquired=true;}
            if(!acquired)throw new IOException("Файл hosts занят.");
            try{
                if((File.GetAttributes(path)&FileAttributes.ReparsePoint)!=0)throw new IOException("Файл hosts перенаправлен.");
                var old=Raw.GetString(File.ReadAllBytes(path));
                string next=Edit(old,enabled);if(next==old)return;
                string temp=Path.Combine(Path.GetDirectoryName(path),Guid.NewGuid()+".tmp");
                try{
                    using(var file=new FileStream(temp,FileMode.CreateNew,FileAccess.Write,FileShare.None)){byte[] b=Raw.GetBytes(next);file.Write(b,0,b.Length);file.Flush(true);}
                    if(Raw.GetString(File.ReadAllBytes(path))!=old)throw new IOException("Файл hosts изменился.");
                    File.Replace(temp,path,null);
                }finally{if(File.Exists(temp))File.Delete(temp);}
            }finally{mutex.ReleaseMutex();}
        }
        using(var flush=System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo(Path.Combine(Environment.SystemDirectory,"ipconfig.exe"),"/flushdns"){UseShellExecute=false,CreateNoWindow=true})){
            if(!flush.WaitForExit(5000)){try{flush.Kill();}catch{}throw new IOException("Не удалось обновить кэш DNS.");}
            if(flush.ExitCode!=0)throw new IOException("Не удалось обновить кэш DNS.");
        }
    }
}
