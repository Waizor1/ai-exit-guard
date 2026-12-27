using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.IO;
using System.Linq;
using System.Net.NetworkInformation;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Tasks;
using System.Web.Script.Serialization;
using System.Windows.Forms;
using Microsoft.Win32;
using Microsoft.Web.WebView2.Core;
using Microsoft.Web.WebView2.WinForms;

sealed class GuardWindow : Form {
    sealed class Route {
        public string Address {get; set;}
        public string IP {get; set;}
        public bool AllowGoogleCountryMismatch {get; set;}
        public bool ProxyOnly {get;set;}
    }
    sealed class SavedProxyItem {
        public string Id {get;set;}
        public string Country {get;set;}
        public string Scheme {get;set;}
        public string Line {get;set;}
        public bool FromStore {get;set;}
        public string ExpiresAt {get;set;}
        public string OrderId {get;set;}
    }
    sealed class StorePurchaseItem {
        public string Id {get;set;}
        public string Kind {get;set;}
        public string Title {get;set;}
        public string Country {get;set;}
        public string ExpiresAt {get;set;}
        public string ProxyLine {get;set;}
        public string CardNumber {get;set;}
        public string CardExp {get;set;}
        public string CardCvc {get;set;}
        public string BillingAddress {get;set;}
        public int AmountUsd {get;set;}
        public string AccountEmail {get;set;}
        public string AccountPass {get;set;}
        public string BindService {get;set;}
        public string OrderId {get;set;}
        public bool Renewable {get;set;}
        public bool Reloadable {get;set;}
    }
    sealed class StoreVectraAuth {
        public string Token {get;set;}
        public long VectraUserId {get;set;}
        public string DisplayName {get;set;}
    }
    sealed class PendingStoreOrder {
        public string OrderId {get;set;}
        public string PaymentUrl {get;set;}
    }
    sealed class CoreCommandResult {
        public string Stdout;
        public string Stderr;
        public int ExitCode;
        public bool TimedOut;
    }
    List<Dictionary<string,object>> storeCatalog=new List<Dictionary<string,object>>();
    bool storeBusy, storeAuthBusy, storeSyncing, storeSwitchingProto, storePollInFlight, storeAuthPollInFlight, storeRedeeming;
    readonly Dictionary<string,object> storeCardStates=new Dictionary<string,object>();
    readonly HashSet<string> cardRefreshInFlight=new HashSet<string>();
    int storeSyncGen;
    int svcAssignSeq;
    bool svcAssignOk;
    string storeStatusMessage="";
    string storePendingOrderId="";
    string storePendingPaymentUrl="";
    StoreVectraAuth storeAuth;
    System.Windows.Forms.Timer storePollTimer, storeAuthPollTimer;
    int storePollAttempts, storeAuthPollAttempts;
    readonly string[] names = {"Общий", "Claude", "ChatGPT", "Antigravity"};
    readonly TextBox[] urls = new TextBox[4];
    readonly ProtocolPicker[] schemes = new ProtocolPicker[4];
    readonly Button[] paste = new Button[4];
    readonly CheckBox[] byField=new CheckBox[4];
    readonly TextBox[] addresses=new TextBox[4], logins=new TextBox[4], passwords=new TextBox[4];
    readonly CheckBox[] reveal=new CheckBox[4];
    ConnectionPane connections;
    DateTime nextFlows;
    readonly string[] pins = new string[4];
    readonly Label status = new Label { AutoSize=true };
    readonly Label[] outcomes = new Label[3];
    [DllImport("dwmapi.dll")] static extern int DwmSetWindowAttribute(IntPtr hwnd, int attr, ref int val, int size);
    [DllImport("uxtheme.dll", CharSet=CharSet.Unicode)] static extern int SetWindowTheme(IntPtr hwnd, string appName, string idList);
    [DllImport("user32.dll")] static extern bool DestroyIcon(IntPtr hIcon);
    WebView2 webView;
    bool webReady;
    string webInitError="";
    readonly TaskCompletionSource<bool> webInitDone=new TaskCompletionSource<bool>();
    string currentStoreDetail="proxy";
    string selectedService="";
    bool autostartState;
    string lastWebPayload="";
    string currentTrayMood="";
    Icon customTrayIcon;
    Icon customAppIcon;
    static GraphicsPath ShieldContourPath(float cx,float topY,float w,float h){
        var p=new GraphicsPath();
        float half=w*0.5f;
        float shY=topY+h*0.16f;
        float midY=topY+h*0.48f;
        float botY=topY+h;
        p.AddLine(cx,topY,cx+half,shY);
        p.AddLine(cx+half,shY,cx+half,midY);
        p.AddBezier(cx+half,midY,cx+half,topY+h*0.76f,cx+w*0.26f,topY+h*0.92f,cx,botY);
        p.AddBezier(cx,botY,cx-w*0.26f,topY+h*0.92f,cx-half,topY+h*0.76f,cx-half,midY);
        p.AddLine(cx-half,midY,cx-half,shY);
        p.CloseFigure();
        return p;
    }
    static Icon IconFromBitmap(Bitmap bmp){
        IntPtr h=bmp.GetHicon();
        try{return (Icon)Icon.FromHandle(h).Clone();}
        finally{DestroyIcon(h);}
    }
    static Icon CreateAppIcon(){
        using(var bmp=new Bitmap(64,64))
        using(var g=Graphics.FromImage(bmp)){
            g.SmoothingMode=SmoothingMode.AntiAlias;
            g.Clear(Color.Transparent);
            using(var tile=RoundRect(4,4,56,56,14))
            using(var bg=new LinearGradientBrush(new Rectangle(4,4,56,56),Color.FromArgb(33,38,45),Color.FromArgb(13,17,23),90f))
            using(var rim=new Pen(Color.FromArgb(72,79,88),1.25f)){
                g.FillPath(bg,tile);
                g.DrawPath(rim,tile);
            }
            using(var halo=new SolidBrush(Color.FromArgb(46,59,201,219)))
                g.FillEllipse(halo,21.2f,21.5f,21.6f,21.6f);
            using(var shield=ShieldContourPath(32f,14f,30f,35f))
            using(var pen=new Pen(Color.White,4.2f){LineJoin=LineJoin.Round,StartCap=LineCap.Round,EndCap=LineCap.Round}){
                g.DrawPath(pen,shield);
            }
            using(var core=new SolidBrush(Color.FromArgb(59,201,219)))
                g.FillEllipse(core,26.2f,26.5f,11.6f,11.6f);
            return IconFromBitmap(bmp);
        }
    }
    static Icon CreateTrayIcon(string mood){
        using(var bmp=new Bitmap(32,32))
        using(var g=Graphics.FromImage(bmp)){
            g.SmoothingMode=SmoothingMode.AntiAlias;
            g.Clear(Color.Transparent);
            bool off=mood=="off";
            Color stroke=off?Color.FromArgb(150,201,209,217):Color.White;
            using(var shield=ShieldContourPath(16f,3.5f,21f,25f))
            using(var pen=new Pen(stroke,2.9f){LineJoin=LineJoin.Round,StartCap=LineCap.Round,EndCap=LineCap.Round}){
                g.DrawPath(pen,shield);
            }
            if(off){
                using(var p=new Pen(stroke,2.6f){StartCap=LineCap.Round,EndCap=LineCap.Round}){
                    g.DrawLine(p,13.2f,12.5f,13.2f,19.5f);
                    g.DrawLine(p,18.8f,12.5f,18.8f,19.5f);
                }
            }else{
                Color dot=Color.FromArgb(59,201,219);
                if(mood=="ok")dot=Color.FromArgb(18,184,134);
                else if(mood=="warn")dot=Color.FromArgb(240,140,0);
                else if(mood=="danger")dot=Color.FromArgb(224,49,49);
                float r=mood=="warn" || mood=="danger"?4.2f:3.7f;
                using(var b=new SolidBrush(dot))
                    g.FillEllipse(b,16f-r,15.8f-r,r*2f,r*2f);
            }
            return IconFromBitmap(bmp);
        }
    }
    void SetTrayMood(string mood){
        if(currentTrayMood==mood && customTrayIcon!=null)return;
        currentTrayMood=mood;
        Icon nextIcon=CreateTrayIcon(mood);
        tray.Icon=nextIcon;
        if(customTrayIcon!=null)customTrayIcon.Dispose();
        customTrayIcon=nextIcon;
    }
    protected override void OnHandleCreated(EventArgs e){
        base.OnHandleCreated(e);
        try{
            int dark=1;
            if(DwmSetWindowAttribute(Handle,20,ref dark,4)!=0)DwmSetWindowAttribute(Handle,19,ref dark,4);
            int corner=2; // DWMWCP_ROUND on Windows 11
            DwmSetWindowAttribute(Handle,33,ref corner,4);
            int caption=0x0017110D; // #0D1117 seamless Vectra deep title bar
            DwmSetWindowAttribute(Handle,35,ref caption,4);
            int border=0x00584F48; // #484F58 Vectra border rim
            DwmSetWindowAttribute(Handle,34,ref border,4);
        }catch{}
    }
    readonly CheckBox allowMismatch = new DarkCheckBox { Dock=DockStyle.Fill,AutoSize=true, Text="Разрешить разные страны Google и IPinfo для Antigravity" };
    sealed class Reading {
        public long Until {get;set;}
        public string Reason {get;set;}
        public bool HighRisk {get;set;}
        public string IP {get;set;}
        public string Country {get;set;}
        public string TraceCountry {get;set;}
        public string Network {get;set;}
        public string Trust {get;set;}
        public string Risk {get;set;}
        public string Detail {get;set;}
        public string RiskDetail {get;set;}
        public string InfoDetail {get;set;}
    }
    bool HasActiveVpn(){
        if(smokeMode)return false;
        try{
            foreach(var nic in NetworkInterface.GetAllNetworkInterfaces()){
                if(nic.OperationalStatus!=OperationalStatus.Up)continue;
                if(nic.NetworkInterfaceType==NetworkInterfaceType.Ppp || nic.NetworkInterfaceType==NetworkInterfaceType.Tunnel)return true;
                string desc=((nic.Name??"")+" "+(nic.Description??"")).ToLowerInvariant();
                if(desc.Contains("wintun") || desc.Contains("wireguard") || desc.Contains("openvpn") || desc.Contains("tap-windows") || desc.Contains("happ") || desc.Contains("sing-box") || desc.Contains("nekobox") || desc.Contains("vpn"))return true;
            }
        }catch{}
        return false;
    }
    DateTime lastReadingAt=DateTime.MinValue;
    string ComputeProxyHealth(long now){
        if(!relayReady || leases==null || leases.Count==0)return "ok";
        bool sawAuth=false, sawRep=false;
        int reached=0, failed=0;
        for(int i=0;i<3;i++){
            Reading r=null;
            if(!leases.TryGetValue(names[i+1],out r) || r==null)continue;
            string reason=r.Reason??"";
            string detail=r.Detail??"";
            if(reason=="Общий прокси на паузе.")continue;
            if(reason.Contains("логин или пароль") || detail.Contains("логин или пароль") || detail.Contains("авторизации SOCKS")){
                sawAuth=true;
            }else if(!String.IsNullOrEmpty(r.IP) || r.Until>now){
                reached++;
                if(r.Until<=now && !r.HighRisk && (reason.Contains("репутации") || reason.Contains("IP123") || reason.Contains("оценки риска") || detail.StartsWith("IP123:",StringComparison.Ordinal))){
                    sawRep=true;
                }
            }else if(!String.IsNullOrEmpty(reason)){
                failed++;
            }
        }
        if(sawAuth)return "authError";
        if(failed>0 && reached==0)return "unreachable";
        if(failed>0 && reached>0)return "degraded";
        if(sawRep && reached>0)return "reputationOnly";
        return "ok";
    }
    List<string> CollectProxyExclusionIps(){
        var result=new List<string>();
        var seen=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        Action<string> add=delegate(string raw){
            string clean=(raw??"").Trim().Trim('[',']');
            if(String.IsNullOrEmpty(clean))return;
            string lower=clean.ToLowerInvariant();
            if(lower=="localhost" || lower.StartsWith("127.",StringComparison.Ordinal) || lower=="::1")return;
            if(seen.Add(lower))result.Add(clean);
        };
        for(int i=0;i<4;i++){
            string hp=ExtractHostPort((urls[i].Text??"").Trim());
            if(!String.IsNullOrEmpty(hp)){
                int colon=hp.LastIndexOf(':');
                add(colon>0?hp.Substring(0,colon):hp);
            }
            add(pins[i]);
        }
        return result;
    }
    List<Dictionary<string,string>> BuildDiagnosticChain(long now,string health,bool vpnActive){
        var steps=new List<Dictionary<string,string>>();
        steps.Add(new Dictionary<string,string>{
            {"id","route"},{"title","Маршрут к прокси"},
            {"detail",vpnActive?"Активен VPN (возможен двойной хоп) — добавьте IP прокси в исключения":"Напрямую"},
            {"state",vpnActive?"warn":"ok"}
        });
        string proxyDetail="Отвечает";
        string proxyState="ok";
        if(!relayReady){proxyDetail="Релей не запущен";proxyState="bad";}
        else if(health=="authError"){proxyDetail="Не подошёл логин или пароль";proxyState="bad";}
        else if(health=="unreachable"){proxyDetail="Не ответил (тайм-аут)";proxyState="bad";}
        else if(health=="degraded"){proxyDetail="Отвечает с обрывами";proxyState="warn";}
        else if(leases==null || leases.Count==0){proxyDetail="Ещё не проверялся";proxyState="neutral";}
        else{
            string firstIp="";
            foreach(var kv in leases){if(kv.Value!=null && !String.IsNullOrEmpty(kv.Value.IP)){firstIp=kv.Value.IP;break;}}
            if(!String.IsNullOrEmpty(firstIp))proxyDetail="Отвечает ("+firstIp+")";
        }
        steps.Add(new Dictionary<string,string>{{"id","proxy"},{"title","Связь с прокси"},{"detail",proxyDetail},{"state",proxyState}});

        var okList=new List<string>();
        var failList=new List<string>();
        bool anyRepIssue=false, anyHighRisk=false;
        if(leases!=null){
            for(int i=0;i<3;i++){
                string svcName=names[i+1];
                Reading r=null;
                if(!leases.TryGetValue(svcName,out r) || r==null)continue;
                if(!String.IsNullOrEmpty(r.IP) || r.Until>now){
                    okList.Add(svcName);
                    if(r.HighRisk && r.Until<=now)anyHighRisk=true;
                    else if(r.Until<=now && ((r.Reason??"").Contains("репутации") || (r.Reason??"").Contains("IP123") || (r.Detail??"").StartsWith("IP123:",StringComparison.Ordinal)))anyRepIssue=true;
                }else if(!String.IsNullOrEmpty(r.Reason) && r.Reason!="Общий прокси на паузе."){
                    failList.Add(svcName);
                }
            }
        }
        string svcDetail="Нет свежей проверки", svcState="neutral";
        if(failList.Count==0 && okList.Count>0){svcDetail="Все сервисы отвечают";svcState="ok";}
        else if(failList.Count>0 && okList.Count>0){svcDetail="Ответили: "+String.Join(", ",okList.ToArray())+" · Сбой: "+String.Join(", ",failList.ToArray());svcState="warn";}
        else if(failList.Count>0){svcDetail="Не ответили через прокси";svcState="bad";}
        steps.Add(new Dictionary<string,string>{{"id","services"},{"title","Сервисы ИИ"},{"detail",svcDetail},{"state",svcState}});

        string repDetail="Не проверена (нет ответа прокси)", repState="neutral";
        if(okList.Count>0){
            if(anyHighRisk){repDetail="Отмечен высокий риск IP";repState="bad";}
            else if(anyRepIssue){repDetail="Сервис оценки временно не ответил — ИИ работают";repState="warn";}
            else{repDetail="Подтверждена";repState="ok";}
        }
        steps.Add(new Dictionary<string,string>{{"id","reputation"},{"title","Оценка репутации"},{"detail",repDetail},{"state",repState}});
        return steps;
    }
    string FriendlyReason(Reading r){
        if(r==null)return "";
        string reason=r.Reason??"";
        string detail=r.Detail??"";
        if((reason.Contains("Прокси не ответил") || detail.Contains("тайм-аут")) && HasActiveVpn()){
            return "Прокси не ответил. Возможно, мешает VPN (двойной хоп) — выключите его на минуту или добавьте IP прокси в исключения.";
        }
        return reason;
    }
    string BuildDiagnosticReport(){
        var sb=new StringBuilder();
        sb.AppendLine("AI Exit Guard "+Application.ProductVersion+" (Windows)");
        sb.AppendLine("Время: "+DateTime.UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ"));
        sb.AppendLine("Режим: "+(ProxyOnly?"Только прокси":"Защита по IP")+" · Прокси: "+proxyBadge.Text);
        sb.AppendLine("VPN-адаптер: "+(HasActiveVpn()?"активен":"нет"));
        sb.AppendLine("");
        for(int i=0;i<3;i++){
            string svcName=names[i+1];
            Reading r=null;
            if(leases!=null)leases.TryGetValue(svcName,out r);
            if(r==null){
                sb.AppendLine(svcName+": нет данных");
                continue;
            }
            var parts=new List<string>();
            parts.Add(svcName+":");
            parts.Add("status="+outcomes[i].Text);
            if(!String.IsNullOrEmpty(r.Reason))parts.Add("reason="+r.Reason);
            if(!String.IsNullOrEmpty(r.IP))parts.Add("ip="+r.IP);
            if(!String.IsNullOrEmpty(r.TraceCountry))parts.Add("traceCountry="+r.TraceCountry);
            if(!String.IsNullOrEmpty(r.Country))parts.Add("ipinfoCountry="+r.Country);
            if(!String.IsNullOrEmpty(r.Trust))parts.Add("trust="+r.Trust);
            if(!String.IsNullOrEmpty(r.Risk))parts.Add("risk="+r.Risk);
            if(!String.IsNullOrEmpty(r.Detail))parts.Add("detail="+r.Detail);
            if(!String.IsNullOrEmpty(r.RiskDetail))parts.Add("riskDetail="+r.RiskDetail);
            if(!String.IsNullOrEmpty(r.InfoDetail))parts.Add("infoDetail="+r.InfoDetail);
            sb.AppendLine(String.Join(" | ",parts.ToArray()));
        }
        return sb.ToString();
    }
    bool ReadAutostartRegistry(){
        try{
            using(var key=Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Run",false)){
                return key!=null && key.GetValue("AI Exit Guard")!=null;
            }
        }catch{return false;}
    }
    bool ReadAutostart(){
        return autostartState;
    }
    void SetAutostart(bool enable){
        if(smokeMode){autostartState=enable;return;}
        try{
            using(var key=Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Run",true)){
                if(key==null)return;
                if(enable)key.SetValue("AI Exit Guard","\""+Application.ExecutablePath+"\"");
                else key.DeleteValue("AI Exit Guard",false);
                autostartState=enable;
            }
        }catch{autostartState=ReadAutostartRegistry();}
    }
    readonly Color ink=Color.FromArgb(255,255,255), muted=Color.FromArgb(139,148,158);
    readonly Color surface=Color.FromArgb(13,17,23), card=Color.FromArgb(22,27,34), cardBorder=Color.FromArgb(72,79,88);
    readonly Color inset=Color.FromArgb(33,38,45), btnFill=Color.FromArgb(33,38,45), btnBorder=Color.FromArgb(72,79,88);
    readonly Color accent=Color.FromArgb(12,133,153);
    Font captionFont, headingFont;
    readonly Label inputFeedback = new Label{AutoSize=true,Visible=false,Dock=DockStyle.Fill};
    readonly Label[] reasons=new Label[3];
    readonly Button checkAddress=new SoftButton();
    readonly Label lastResult=new Label{Text="Адрес ещё не проверен",AutoSize=true,Anchor=AnchorStyles.Left};
    readonly Label modeHint=new Label {AutoSize=true,Dock=DockStyle.Fill};
    readonly Label patchState=new Label{AutoSize=true,Dock=DockStyle.Fill,ForeColor=Color.FromArgb(139,148,158)};
    readonly Label patchError=new Label{AutoSize=true,Dock=DockStyle.Fill,ForeColor=Color.FromArgb(255,107,107),Visible=false,Margin=new Padding(2,2,2,2)};
    Button patchButton;
    bool patchBusy;
    string patchStateCode="unknown";
    string patchSummary="";
    readonly Label updateState=new Label{AutoSize=true,Dock=DockStyle.Fill,ForeColor=Color.FromArgb(139,148,158)};
    Button updateButton;
    RoundedCard updateBanner;
    Label updateBannerText;
    Button updateBannerButton;
    bool updateBusy;
    string availableVersion="";
    bool diagBusy;
    string diagState="idle";
    string diagReportId="";
    string diagDetail="";
    string lastDiagJson="";
    TaskCompletionSource<string> pendingRelayDiag;
    readonly string savedLibrary;
    readonly string dismissedStoreProxiesFile;
    readonly List<SavedProxyItem> savedProxies=new List<SavedProxyItem>();
    readonly HashSet<string> dismissedStoreProxies=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
    readonly Dictionary<string,object> proxyPrechecks=new Dictionary<string,object>();
    readonly HashSet<string> precheckBusyKeys=new HashSet<string>();
    readonly System.Threading.SemaphoreSlim precheckGate=new System.Threading.SemaphoreSlim(3,3);
    RoundedCard savedProxiesCard;
    TableLayoutPanel savedProxiesList;
    readonly string savedPurchasesFile;
    readonly string savedStoreAuthFile;
    readonly string pendingOrderFile;
    readonly List<StorePurchaseItem> storePurchases=new List<StorePurchaseItem>();
    TableLayoutPanel storeDetailHost;
    Label storePurchasesCount;
    Button routeOptions;
    RoundedCard optionalRoutes;
    readonly Label proxyBadge=new Label{AutoSize=true};
    readonly Label verdict=new Label{AutoSize=true,Dock=DockStyle.Fill};
    Glyph verdictGlyph;
    RoundedCard summary;
    Button ActionButton(string title, EventHandler click) {
        var button=new SoftButton{Text=title,AutoSize=true,FlatStyle=FlatStyle.Flat,ForeColor=ink,BackColor=btnFill,BorderColor=btnBorder,Padding=new Padding(11,4,11,4)};
        button.MinimumSize=new Size(0,30);
        button.Cursor=Cursors.Hand;button.FlatAppearance.BorderSize=0;button.Click+=click;return button;
    }
    sealed class DarkMenuTable : ProfessionalColorTable {
        public override Color ToolStripDropDownBackground { get { return Color.FromArgb(33,38,45); } }
        public override Color MenuBorder { get { return Color.FromArgb(72,79,88); } }
        public override Color MenuItemBorder { get { return Color.FromArgb(12,133,153); } }
        public override Color MenuItemSelected { get { return Color.FromArgb(12,133,153); } }
        public override Color ImageMarginGradientBegin { get { return Color.FromArgb(33,38,45); } }
        public override Color ImageMarginGradientMiddle { get { return Color.FromArgb(33,38,45); } }
        public override Color ImageMarginGradientEnd { get { return Color.FromArgb(33,38,45); } }
    }
    static ContextMenuStrip DarkMenu() {
        var m=new ContextMenuStrip{BackColor=Color.FromArgb(33,38,45),ForeColor=Color.White,ShowImageMargin=false};
        m.Renderer=new ToolStripProfessionalRenderer(new DarkMenuTable());
        return m;
    }
    sealed class CountryPicker : SoftButton {
        readonly ContextMenuStrip menu=DarkMenu();
        public string SelectedCountry { get { return Text; } }
        public CountryPicker(string[] items){
            BackColor=Color.FromArgb(33,38,45);ForeColor=Color.White;
            BorderColor=Color.FromArgb(72,79,88);TextAlign=ContentAlignment.MiddleLeft;
            FlatStyle=FlatStyle.Flat;FlatAppearance.BorderSize=0;Cursor=Cursors.Hand;
            Padding=new Padding(11,4,28,4);MinimumSize=new Size(0,32);Height=32;
            foreach(string item in items){
                string label=item;
                var mi=new ToolStripMenuItem(label){ForeColor=Color.White};
                mi.Click+=(s,e)=>{Text=label;Invalidate();};
                menu.Items.Add(mi);
            }
            if(items.Length>0)Text=items[0];
            Click+=(s,e)=>menu.Show(this,0,Height+2);
            Disposed+=(s,e)=>menu.Dispose();
        }
        protected override void OnPaint(PaintEventArgs e){
            base.OnPaint(e);
            int cx=Width-15,cy=Height/2;
            e.Graphics.SmoothingMode=SmoothingMode.AntiAlias;
            using(var pen=new Pen(Color.FromArgb(139,148,158),1.6f){StartCap=LineCap.Round,EndCap=LineCap.Round,LineJoin=LineJoin.Round})
                e.Graphics.DrawLines(pen,new[]{new Point(cx-4,cy-2),new Point(cx,cy+2),new Point(cx+4,cy-2)});
        }
    }
    static GraphicsPath RoundRect(int x,int y,int w,int h,int radius){
        var path=new GraphicsPath();
        int d=Math.Min(Math.Min(w,h),radius*2);
        if(d<1){path.AddRectangle(new Rectangle(x,y,w,h));return path;}
        path.AddArc(x,y,d,d,180,90);path.AddArc(x+w-d,y,d,d,270,90);
        path.AddArc(x+w-d,y+h-d,d,d,0,90);path.AddArc(x,y+h-d,d,d,90,90);path.CloseFigure();
        return path;
    }
    static Color EffectiveBackColor(Control control,Color fallback){
        for(var p=control;p!=null;p=p.Parent)if(p.BackColor.A>0)return p.BackColor;
        return fallback;
    }
    static void PaintSurface(Control control,Graphics g,Color fill,Color border,int radius){
        int w=control.Width-1,h=control.Height-1;
        if(w<1 || h<1)return;
        g.Clear(EffectiveBackColor(control.Parent,fill));
        g.SmoothingMode=SmoothingMode.AntiAlias;
        using(var path=RoundRect(0,0,w,h,radius)){
            using(var brush=new SolidBrush(fill))g.FillPath(brush,path);
            if(border.A>0){using(var pen=new Pen(border,1f))g.DrawPath(pen,path);}
        }
    }
    sealed class RoundedCard : TableLayoutPanel {
        public Color BorderColor=Color.FromArgb(72,79,88);
        public int Radius=12;
        public RoundedCard(){DoubleBuffered=true;}
        protected override void OnPaintBackground(PaintEventArgs e){PaintSurface(this,e.Graphics,BackColor,BorderColor,Radius);}
    }
    enum Mark { Shield, Sun, Chat, Stars, Bolt, Globe, Arrows, CheckCircle, Warn }
    sealed class Glyph : Control {
        public Mark CurrentMark;
        public Glyph(Mark mark,Color color){
            CurrentMark=mark;ForeColor=color;Size=new Size(20,20);Margin=new Padding(0,4,8,0);
            TabStop=false;AccessibleRole=AccessibleRole.None;
            SetStyle(ControlStyles.OptimizedDoubleBuffer|ControlStyles.AllPaintingInWmPaint|ControlStyles.UserPaint,true);
        }
        protected override void OnPaint(PaintEventArgs e){
            e.Graphics.Clear(EffectiveBackColor(Parent,BackColor));
            Graphics g=e.Graphics;g.SmoothingMode=SmoothingMode.AntiAlias;
            float scale=Math.Min(ClientSize.Width,ClientSize.Height)/24f;g.ScaleTransform(scale,scale);
            using(var pen=new Pen(ForeColor,1.8f){StartCap=LineCap.Round,EndCap=LineCap.Round,LineJoin=LineJoin.Round})
            using(var brush=new SolidBrush(ForeColor)){
                if(CurrentMark==Mark.Shield){
                    g.DrawPolygon(pen,new[]{new Point(12,2),new Point(21,6),new Point(20,14),new Point(17,18),new Point(12,22),new Point(7,18),new Point(4,14),new Point(3,6)});
                    g.DrawLines(pen,new[]{new Point(7,11),new Point(11,15),new Point(17,8)});
                }else if(CurrentMark==Mark.CheckCircle){
                    g.FillEllipse(brush,2,2,20,20);
                    using(var chk=new Pen(Color.FromArgb(18,30,22),2.3f){StartCap=LineCap.Round,EndCap=LineCap.Round,LineJoin=LineJoin.Round})
                        g.DrawLines(chk,new[]{new PointF(7.5f,12.2f),new PointF(10.6f,15.3f),new PointF(16.6f,9.0f)});
                }else if(CurrentMark==Mark.Warn){
                    g.FillPolygon(brush,new[]{new PointF(12,2.5f),new PointF(22,20.5f),new PointF(2,20.5f)});
                    using(var ex=new Pen(Color.FromArgb(30,24,14),2.1f){StartCap=LineCap.Round})
                        g.DrawLine(ex,12,9,12,14.5f);
                    using(var dot=new SolidBrush(Color.FromArgb(30,24,14)))
                        g.FillEllipse(dot,10.8f,16.5f,2.4f,2.4f);
                }else if(CurrentMark==Mark.Bolt){
                    g.DrawPolygon(pen,new[]{new Point(12,2),new Point(21,6),new Point(20,14),new Point(17,18),new Point(12,22),new Point(7,18),new Point(4,14),new Point(3,6)});
                    g.FillPolygon(brush,new[]{new Point(13,6),new Point(8,13),new Point(12,13),new Point(11,18),new Point(16,11),new Point(12,11)});
                }else if(CurrentMark==Mark.Globe){
                    g.DrawEllipse(pen,3,3,18,18);
                    g.DrawEllipse(pen,8,3,8,18);
                    g.DrawLine(pen,3,12,21,12);
                }else if(CurrentMark==Mark.Arrows){
                    g.DrawLine(pen,5,9,19,9);g.DrawLines(pen,new[]{new Point(15,5),new Point(19,9),new Point(15,13)});
                    g.DrawLine(pen,19,15,5,15);g.DrawLines(pen,new[]{new Point(9,11),new Point(5,15),new Point(9,19)});
                }else if(CurrentMark==Mark.Sun){
                    g.FillEllipse(brush,7,7,10,10);
                    for(int i=0;i<8;i++){
                        double a=i*Math.PI/4;float x=(float)Math.Cos(a),y=(float)Math.Sin(a);
                        g.DrawLine(pen,12+7*x,12+7*y,12+10*x,12+10*y);
                    }
                }else if(CurrentMark==Mark.Chat){
                    g.DrawEllipse(pen,2,3,15,11);g.DrawLine(pen,6,13,4,17);
                    g.FillEllipse(brush,8,9,14,10);
                    g.FillPolygon(brush,new[]{new Point(15,17),new Point(21,21),new Point(20,16)});
                }else{
                    g.FillPolygon(brush,new[]{new Point(10,4),new Point(12,11),new Point(19,13),new Point(12,15),new Point(10,22),new Point(8,15),new Point(1,13),new Point(8,11)});
                    g.FillPolygon(brush,new[]{new Point(18,1),new Point(19,4),new Point(23,6),new Point(19,7),new Point(18,11),new Point(17,7),new Point(14,6),new Point(17,4)});
                }
            }
        }
    }
    class SoftButton : Button {
        public Color BorderColor=Color.Transparent;
        public SoftButton(){DoubleBuffered=true;}
        protected override void OnPaint(PaintEventArgs e){
            bool hover=Enabled && ClientRectangle.Contains(PointToClient(MousePosition));
            Color fill=Enabled?BackColor:Color.FromArgb(22,27,34);
            Color border=Enabled?BorderColor:Color.FromArgb(48,54,61);
            PaintSurface(this,e.Graphics,hover?ControlPaint.Light(fill,.14f):fill,border,7);
            var alignment=TextAlign==ContentAlignment.MiddleLeft?TextFormatFlags.Left:TextFormatFlags.HorizontalCenter;
            var rect=new Rectangle(Padding.Left,0,Math.Max(0,Width-Padding.Left-Padding.Right),Height);
            TextRenderer.DrawText(e.Graphics,Text,Font,rect,Enabled?ForeColor:Color.FromArgb(139,148,158),alignment|TextFormatFlags.VerticalCenter|TextFormatFlags.EndEllipsis|TextFormatFlags.NoPadding);
            if(Focused && ShowFocusCues)ControlPaint.DrawFocusRectangle(e.Graphics,Rectangle.Inflate(ClientRectangle,-4,-4),ForeColor,BackColor);
        }
    }
    sealed class DarkCheckBox : CheckBox {
        public DarkCheckBox(){
            AutoSize=true;Cursor=Cursors.Hand;ForeColor=Color.FromArgb(201,209,217);
            SetStyle(ControlStyles.UserPaint|ControlStyles.OptimizedDoubleBuffer|ControlStyles.AllPaintingInWmPaint|ControlStyles.ResizeRedraw,true);
        }
        public override Size GetPreferredSize(Size proposedSize){
            var sz=TextRenderer.MeasureText(Text,Font);
            return new Size(sz.Width+26,Math.Max(22,sz.Height+4));
        }
        protected override void OnPaint(PaintEventArgs e){
            Color bg=EffectiveBackColor(Parent,Color.FromArgb(22,27,34));
            e.Graphics.Clear(bg);
            e.Graphics.SmoothingMode=SmoothingMode.AntiAlias;
            int box=15,y=(Height-box)/2;
            Color fill=Checked?Color.FromArgb(12,133,153):Color.FromArgb(33,38,45);
            Color border=Checked?Color.FromArgb(12,133,153):Color.FromArgb(72,79,88);
            if(!Enabled){fill=Color.FromArgb(33,38,45);border=Color.FromArgb(48,54,61);}
            using(var path=RoundRect(1,y,box,box,4)){
                using(var brush=new SolidBrush(fill))e.Graphics.FillPath(brush,path);
                using(var pen=new Pen(border,1f))e.Graphics.DrawPath(pen,path);
            }
            if(Checked){
                using(var pen=new Pen(Color.White,1.9f){StartCap=LineCap.Round,EndCap=LineCap.Round,LineJoin=LineJoin.Round})
                    e.Graphics.DrawLines(pen,new[]{new PointF(4.5f,y+7.8f),new PointF(7.2f,y+10.5f),new PointF(12.2f,y+4.8f)});
            }
            var textRect=new Rectangle(23,0,Math.Max(0,Width-23),Height);
            TextRenderer.DrawText(e.Graphics,Text,Font,textRect,Enabled?ForeColor:Color.FromArgb(139,148,158),TextFormatFlags.Left|TextFormatFlags.VerticalCenter|TextFormatFlags.EndEllipsis);
        }
    }
    sealed class ProtocolPicker : TableLayoutPanel {
        public static readonly string[] Choices={"HTTP","HTTPS","SOCKS5"};
        public event EventHandler Changed;
        public string Selected {
            get{foreach(RadioButton b in Controls)if(b.Checked)return b.Text;return Choices[0];}
            set{foreach(RadioButton b in Controls)if(b.Text==value)b.Checked=true;}
        }
        sealed class Segment : RadioButton {
            public Segment(){
                Appearance=Appearance.Button;AutoSize=true;Dock=DockStyle.Fill;FlatStyle=FlatStyle.Flat;
                Margin=new Padding(2);Padding=new Padding(4,5,4,5);Cursor=Cursors.Hand;
                SetStyle(ControlStyles.UserPaint|ControlStyles.OptimizedDoubleBuffer|ControlStyles.AllPaintingInWmPaint|ControlStyles.ResizeRedraw,true);
            }
            protected override void OnPaint(PaintEventArgs e){
                e.Graphics.Clear(Color.FromArgb(33,38,45));
                e.Graphics.SmoothingMode=SmoothingMode.AntiAlias;
                if(Checked){
                    using(var path=RoundRect(0,0,Width-1,Height-1,6)){
                        using(var brush=new SolidBrush(Color.FromArgb(48,54,61)))e.Graphics.FillPath(brush,path);
                        using(var pen=new Pen(Color.FromArgb(72,79,88),1f))e.Graphics.DrawPath(pen,path);
                    }
                }
                TextRenderer.DrawText(e.Graphics,Text,Font,ClientRectangle,Checked?Color.White:Color.FromArgb(139,148,158),TextFormatFlags.HorizontalCenter|TextFormatFlags.VerticalCenter);
            }
        }
        protected override void OnPaintBackground(PaintEventArgs e){
            PaintSurface(this,e.Graphics,Color.FromArgb(33,38,45),Color.FromArgb(72,79,88),8);
        }
        public ProtocolPicker(){
            DoubleBuffered=true;AutoSize=true;Dock=DockStyle.Fill;ColumnCount=3;Padding=new Padding(2);Margin=new Padding(0,3,0,8);
            foreach(string choice in Choices){
                ColumnStyles.Add(new ColumnStyle(SizeType.Percent,100f/3));
                var b=new Segment{Text=choice};
                b.CheckedChanged+=(sender,e)=>{b.Invalidate();if(b.Checked && Changed!=null)Changed(this,e);};
                Controls.Add(b);
            }
            Selected=Choices[0];
        }
    }
    RoundedCard Card() {
        var panel=new RoundedCard {AutoSize=true,AutoSizeMode=AutoSizeMode.GrowAndShrink,Dock=DockStyle.Top,ColumnCount=1,BackColor=card,BorderColor=cardBorder,Padding=new Padding(14,10,14,10),Margin=new Padding(0,5,0,5)};
        panel.ColumnStyles.Add(new ColumnStyle(SizeType.Percent,100));return panel;
    }
    readonly TabControl pages=new TabControl { Dock=DockStyle.Fill };
    TableLayoutPanel Page(string title) {
        var tab=new TabPage(title){ForeColor=ink,BackColor=surface,AutoScroll=true};
        tab.HandleCreated+=(s,e)=>{try{SetWindowTheme(tab.Handle,"DarkMode_Explorer",null);}catch{}};
        var grid=new TableLayoutPanel {AutoSize=true,AutoSizeMode=AutoSizeMode.GrowAndShrink,Dock=DockStyle.Top,ColumnCount=1,Padding=new Padding(16,10,16,16)};
        grid.ColumnStyles.Add(new ColumnStyle(SizeType.Percent,100));
        tab.Controls.Add(grid);pages.TabPages.Add(tab);
        var header=new TableLayoutPanel{AutoSize=true,Dock=DockStyle.Fill,ColumnCount=3,Margin=new Padding(0,0,0,6)};
        header.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        header.ColumnStyles.Add(new ColumnStyle(SizeType.Percent,100));
        header.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        if(pages.TabCount>1)header.Controls.Add(ActionButton("←  Назад",(s,e)=>pages.SelectedIndex=0),0,0);
        var identity=new FlowLayoutPanel{AutoSize=true,Dock=DockStyle.Fill,Margin=Padding.Empty,WrapContents=true};
        var name=Copy("AI Exit Guard",true);
        name.Margin=new Padding(2,6,4,4);
        if(pages.TabCount==1)identity.Controls.Add(new Glyph(Mark.Shield,ink));
        identity.Controls.Add(name);
        var version=Copy(Application.ProductVersion,false);version.Name="ProductVersion";
        version.Font=captionFont;
        version.AccessibleName="Версия "+version.Text;version.Margin=new Padding(2,8,2,4);
        identity.Controls.Add(version);header.Controls.Add(identity,1,0);
        if(pages.TabCount==1){
            var topBtns=new FlowLayoutPanel{AutoSize=true,Margin=Padding.Empty,WrapContents=false,Anchor=AnchorStyles.Right,BackColor=Color.Transparent};
            var shopBtn=ActionButton("Магазин",(sender,e)=>pages.SelectedIndex=4);
            shopBtn.BackColor=Color.FromArgb(18,45,54);((SoftButton)shopBtn).BorderColor=Color.FromArgb(46,120,136);shopBtn.ForeColor=Color.FromArgb(102,217,232);
            shopBtn.Margin=new Padding(0,0,6,0);
            var gear=ActionButton("Настройки",(sender,e)=>pages.SelectedIndex=3);
            gear.Margin=Padding.Empty;
            topBtns.Controls.Add(shopBtn);topBtns.Controls.Add(gear);
            header.Controls.Add(topBtns,2,0);
        }
        grid.Controls.Add(header);
        return grid;
    }
    Label Copy(string text,bool heading) {
        return new Label {Text=text,AutoSize=true,Dock=DockStyle.Fill,ForeColor=heading?ink:muted,
            Font=heading?(headingFont??Font):(captionFont??Font),Margin=new Padding(2,heading?6:2,2,2)};
    }
    RoundedCard EntryBox(TextBox input){
        var box=new RoundedCard{Dock=DockStyle.Fill,AutoSize=true,ColumnCount=1,BackColor=inset,BorderColor=Color.FromArgb(72,79,88),Radius=8,Padding=new Padding(10,7,10,7),Margin=new Padding(0,4,0,6)};
        box.ColumnStyles.Add(new ColumnStyle(SizeType.Percent,100));
        input.Anchor=AnchorStyles.Left|AnchorStyles.Right;input.BackColor=box.BackColor;input.ForeColor=ink;input.BorderStyle=BorderStyle.None;
        box.Controls.Add(input);return box;
    }
    TextBox AddEntry(TableLayoutPanel panel,string label,int i){
        var entry=new TextBox{AccessibleName=names[i]+" — "+label};
        panel.Controls.Add(Copy(label,false));panel.Controls.Add(EntryBox(entry));
        return entry;
    }
    string FieldLine(int i){
        string host=addresses[i].Text.Trim(),user=logins[i].Text,password=passwords[i].Text;
        if(user=="" && password=="")return host;
        return Uri.EscapeDataString(user)+":"+Uri.EscapeDataString(password)+"@"+host;
    }
    bool ValidFields(int i){
        string host=addresses[i].Text.Trim();
        if(host=="")return logins[i].Text=="" && passwords[i].Text=="";
        int port;Uri uri;
        int colon=host.LastIndexOf(':');
        return colon>0 && int.TryParse(host.Substring(colon+1),out port) && port>0 && port<=65535 &&
            host.IndexOfAny(new[]{'@','/','?','#','\\',' '})<0 && Uri.TryCreate("http://"+host,UriKind.Absolute,out uri) &&
            uri.Port==port && (passwords[i].Text=="" || logins[i].Text!="");
    }
    void ProxyInputs(TableLayoutPanel grid,int i) {
        var fields=Card();fields.ColumnCount=2;fields.ColumnStyles.Clear();
        fields.ColumnStyles.Add(new ColumnStyle(SizeType.Percent,100));
        fields.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        fields.Controls.Add(Copy("Протокол",false),0,0);
        schemes[i]=new ProtocolPicker{AccessibleName=names[i]+" — протокол"};
        fields.Controls.Add(schemes[i],0,1);fields.SetColumnSpan(schemes[i],2);
        var hint=Copy("Строка прокси · логин:пароль@адрес:порт",false);
        fields.Controls.Add(hint,0,2);fields.SetColumnSpan(hint,2);
        urls[i]=new TextBox{AccessibleName=names[i]+" — строка прокси",Anchor=AnchorStyles.Left|AnchorStyles.Right,UseSystemPasswordChar=false};
        var slot=new TableLayoutPanel{ColumnCount=1,Dock=DockStyle.Fill,AutoSize=true,Margin=Padding.Empty};slot.ColumnStyles.Add(new ColumnStyle(SizeType.Percent,100));
        fields.Controls.Add(slot,0,3);fields.SetColumnSpan(slot,2);
        var input=EntryBox(urls[i]);slot.Controls.Add(input);
        paste[i]=ActionButton("Вставить",(sender,e)=>{
            try{
                string line=Clipboard.GetText().Trim();
                if(line.Length>0)urls[i].Text=line;
                urls[i].Focus();
            }catch(System.Runtime.InteropServices.ExternalException){MessageBox.Show(this,"Буфер обмена занят. Попробуйте ещё раз.");}
        });
        paste[i].BackColor=btnFill;paste[i].AccessibleName="Вставить прокси — "+names[i];
        fields.Controls.Add(paste[i],0,4);
        schemes[i].Changed+=(sender,e)=>pins[i]=null;
        urls[i].TextChanged+=(sender,e)=>{
            pins[i]=null;
            string raw=urls[i].Text.Trim();
            int separator=raw.IndexOf("://",StringComparison.Ordinal);
            if(separator<1)return;
            string scheme=raw.Substring(0,separator).ToUpperInvariant();
            if(scheme=="SOCKS5H")scheme="SOCKS5";
            if(Array.IndexOf(ProtocolPicker.Choices,scheme)<0)return;
            schemes[i].Selected=scheme;
            urls[i].Text=raw.Substring(separator+3);
            urls[i].SelectionStart=urls[i].TextLength;
        };
        reveal[i]=new DarkCheckBox{Text="Показывать строку",Checked=true,Dock=DockStyle.Fill,Margin=new Padding(0,4,0,0)};
        var parts=new TableLayoutPanel{AutoSize=true,Dock=DockStyle.Top,ColumnCount=1,Margin=Padding.Empty,Visible=false};
        parts.ColumnStyles.Add(new ColumnStyle(SizeType.Percent,100));
        addresses[i]=AddEntry(parts,"Адрес и порт",i);
        logins[i]=AddEntry(parts,"Логин",i);passwords[i]=AddEntry(parts,"Пароль",i);
        slot.Controls.Add(parts);
        byField[i]=new DarkCheckBox{Text="Ввести по полям",Anchor=AnchorStyles.Right};
        fields.Controls.Add(byField[i],1,0);
        bool filling=false;
        byField[i].CheckedChanged+=(sender,e)=>{
            bool split=byField[i].Checked;
            if(split){
                filling=true;
                try{
                    string raw=urls[i].Text.Trim();
                    if(raw.Length==0){addresses[i].Clear();logins[i].Clear();passwords[i].Clear();}
                    else{
                        var ep=Endpoint(schemes[i].Selected.ToLowerInvariant()+"://"+raw);
                        addresses[i].Text=(ep.Host.Contains(":")?"["+ep.Host.Trim('[',']')+"]":ep.Host)+":"+ep.Port;
                        logins[i].Text=ep.User;passwords[i].Text=ep.Password;
                    }
                }catch(FormatException){addresses[i].Text=urls[i].Text;logins[i].Clear();passwords[i].Clear();}
                finally{filling=false;}
            }
            input.Visible=hint.Visible=paste[i].Visible=!split;parts.Visible=split;
            reveal[i].Text=split?"Показывать пароль":"Показывать строку";
        };
        foreach(var part in new[]{addresses[i],logins[i],passwords[i]})
            part.TextChanged+=(sender,e)=>{if(byField[i].Checked && !filling)urls[i].Text=FieldLine(i);};
        reveal[i].CheckedChanged+=(sender,e)=>{urls[i].UseSystemPasswordChar=passwords[i].UseSystemPasswordChar=!reveal[i].Checked;};
        fields.Controls.Add(reveal[i],0,5);fields.SetColumnSpan(reveal[i],2);
        grid.Controls.Add(fields);
    }
    void ShowIdle(string message) {
        for(int i=0;i<outcomes.Length;i++){
            outcomes[i].Text=message;outcomes[i].ForeColor=muted;
            ShowReason(i,"");
        }
    }
    // Keep the native CheckBox semantics for keyboard and screen readers.
    sealed class ModeSwitch : CheckBox {
        public ModeSwitch(){
            Text="Защита по IP";AccessibleName=Text;Dock=DockStyle.Fill;
            AutoSize=false;Height=32;Margin=new Padding(4,3,4,0);Cursor=Cursors.Hand;
            SetStyle(ControlStyles.UserPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw,true);
        }
        protected override void OnPaint(PaintEventArgs e){
            e.Graphics.Clear(BackColor);
            int h=Math.Max(16,Font.Height),w=2*h;
            var track=new Rectangle(Width-w-2,(Height-h)/2,w,h);
            Color trackColor=Checked?Color.FromArgb(12,133,153):Color.FromArgb(48,54,61);
            e.Graphics.SmoothingMode=SmoothingMode.AntiAlias;
            using(var path=new GraphicsPath()){
                path.AddArc(track.Left,track.Top,h,h,90,180);
                path.AddArc(track.Right-h,track.Top,h,h,270,180);path.CloseFigure();
                using(var brush=new SolidBrush(trackColor))e.Graphics.FillPath(brush,path);
            }
            int thumb=h-4;
            e.Graphics.FillEllipse(Brushes.White,Checked?track.Right-thumb-2:track.Left+2,track.Top+2,thumb,thumb);
            var label=new Rectangle(0,0,Math.Max(0,track.Left-8),Height);
            TextRenderer.DrawText(e.Graphics,Text,Font,label,ForeColor,TextFormatFlags.VerticalCenter | TextFormatFlags.Left);
            if(Focused && ShowFocusCues)ControlPaint.DrawFocusRectangle(e.Graphics,ClientRectangle,ForeColor,BackColor);
        }
    }
    readonly ModeSwitch protection=new ModeSwitch();
    bool ProxyOnly {get{return !protection.Checked;}}
    readonly Button dns=new Button();
    readonly bool smokeMode;
    readonly string ownedDomains;
    bool routingSetup, checkingProxy, retrying;
    int retryDelay=1;
    DateTime retryAt, readySince;
    readonly Button start = new SoftButton();
    readonly NotifyIcon tray = new NotifyIcon();
    readonly ToolTip detail=new ToolTip();
    readonly Timer timer = new Timer();
    readonly JavaScriptSerializer json = new JavaScriptSerializer();
    readonly string saved;
    readonly string protectionPrefFile;
    readonly string dir = AppDomain.CurrentDomain.BaseDirectory;
    Process relay;
    Task<string> next;
    bool quitting, relayReady, loadingSaved;
    Dictionary<string,Reading> leases;
    public GuardWindow(string dataDirectory,bool smoke) {
        SuspendLayout();
        smokeMode=smoke;
        autostartState=smoke?false:ReadAutostartRegistry();
        ownedDomains=Path.Combine(dataDirectory,"managed-domains");
        protection.Checked=false;
        saved=Path.Combine(dataDirectory,"routes.bin");
        protectionPrefFile=Path.Combine(dataDirectory,"protection-pref.txt");
        savedLibrary=Path.Combine(dataDirectory,"proxy-library.bin");
        dismissedStoreProxiesFile=Path.Combine(dataDirectory,"dismissed-store-proxies.txt");
        savedPurchasesFile=Path.Combine(dataDirectory,"store-purchases.bin");
        savedStoreAuthFile=Path.Combine(dataDirectory,"store-auth.bin");
        pendingOrderFile=Path.Combine(dataDirectory,"store-pending-order.json");
        Text="AI Exit Guard"; Font=new Font("Segoe UI",9.5F);
        captionFont=new Font("Segoe UI",8.5F);
        headingFont=new Font("Segoe UI Semibold",10F);
        AutoScaleDimensions=new SizeF(96,96);AutoScaleMode=AutoScaleMode.Dpi;
        ClientSize=new Size(450,Math.Min(785,Screen.FromControl(this).WorkingArea.Height-40));MinimumSize=new Size(390,440);BackColor=surface;ForeColor=ink;
        pages.Appearance=TabAppearance.FlatButtons;pages.SizeMode=TabSizeMode.Fixed;pages.ItemSize=new Size(0,1);pages.TabStop=false;
        Controls.Add(pages);
        var home=Page("Главная");var settings=Page("Прокси");
        summary=Card();summary.Padding=new Padding(14,10,14,10);
        var heroRow=new TableLayoutPanel{AutoSize=true,Dock=DockStyle.Fill,ColumnCount=2,Margin=Padding.Empty,BackColor=Color.Transparent};
        heroRow.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));heroRow.ColumnStyles.Add(new ColumnStyle(SizeType.Percent,100));
        verdictGlyph=new Glyph(Mark.Shield,ink);verdictGlyph.Size=new Size(22,22);verdictGlyph.Anchor=AnchorStyles.Left;verdictGlyph.Margin=new Padding(0,2,9,0);
        heroRow.Controls.Add(verdictGlyph,0,0);
        verdict.Font=new Font("Segoe UI Semibold",15.5F);verdict.Margin=new Padding(0,0,0,1);heroRow.Controls.Add(verdict,1,0);
        summary.Controls.Add(heroRow);
        status.AccessibleName="Причина текущего состояния";status.Dock=DockStyle.Fill;status.Margin=new Padding(0,2,0,1);status.ForeColor=muted;status.Font=captionFont;summary.Controls.Add(status);home.Controls.Add(summary);
        var results=Card();results.ColumnCount=3;results.ColumnStyles.Clear();results.Padding=new Padding(14,9,14,9);
        results.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));results.ColumnStyles.Add(new ColumnStyle(SizeType.Percent,44));results.ColumnStyles.Add(new ColumnStyle(SizeType.Percent,56));
        var services=Copy("Сервисы",true);services.Font=captionFont;services.Margin=new Padding(0,0,0,5);services.ForeColor=muted;
        results.Controls.Add(services,0,0);results.SetColumnSpan(services,3);
        var marks=new[]{Mark.Sun,Mark.Chat,Mark.Stars};
        var colors=new[]{Color.FromArgb(240,140,0),Color.FromArgb(18,184,134),Color.FromArgb(151,117,250)};
        for(int i=0;i<3;i++){
            int row=1+3*i;
            var name=Copy(names[i+1],true);
            results.Controls.Add(new Glyph(marks[i],colors[i]),0,row);
            name.Margin=new Padding(0,4,2,1);results.Controls.Add(name,1,row);
            outcomes[i]=Copy("",false);outcomes[i].AccessibleName=names[i+1]+" — статус";
            outcomes[i].Font=new Font("Segoe UI Semibold",9F);
            outcomes[i].TextAlign=ContentAlignment.MiddleRight;outcomes[i].Margin=new Padding(2,4,0,1);
            results.Controls.Add(outcomes[i],2,row);
            reasons[i]=Copy("",false);reasons[i].Margin=new Padding(0,0,0,5);
            results.Controls.Add(reasons[i],1,row+1);results.SetColumnSpan(reasons[i],2);
            if(i<2){
                var divider=new Panel{Height=1,Dock=DockStyle.Top,Margin=new Padding(0,1,0,2),BackColor=cardBorder};
                results.Controls.Add(divider,0,row+2);results.SetColumnSpan(divider,3);
            }
        }
        home.Controls.Add(results);
        var proxyCard=Card();proxyCard.Padding=new Padding(14,9,14,9);
        var proxyHeader=new TableLayoutPanel{AutoSize=true,Dock=DockStyle.Fill,ColumnCount=4,Margin=new Padding(0,0,0,4),Cursor=Cursors.Hand,BackColor=Color.Transparent};
        proxyHeader.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        proxyHeader.ColumnStyles.Add(new ColumnStyle(SizeType.Percent,100));
        proxyHeader.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        proxyHeader.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        var proxyIcon=new Glyph(Mark.Globe,muted);proxyIcon.Size=new Size(18,18);proxyIcon.Margin=new Padding(0,3,8,0);
        var edit=Copy("Добавить прокси",true);edit.Margin=new Padding(0,2,4,2);edit.Cursor=Cursors.Hand;
        proxyBadge.ForeColor=muted;proxyBadge.Font=captionFont;proxyBadge.Margin=new Padding(4,3,4,2);proxyBadge.Cursor=Cursors.Hand;
        var proxyChev=Copy("›",false);proxyChev.Font=new Font("Segoe UI",11F);proxyChev.Anchor=AnchorStyles.Right;proxyChev.Margin=new Padding(0,1,0,2);proxyChev.Cursor=Cursors.Hand;
        EventHandler openProxy=(sender,e)=>pages.SelectedIndex=1;
        proxyHeader.Click+=openProxy;proxyIcon.Click+=openProxy;edit.Click+=openProxy;proxyBadge.Click+=openProxy;proxyChev.Click+=openProxy;
        proxyHeader.Controls.Add(proxyIcon,0,0);proxyHeader.Controls.Add(edit,1,0);proxyHeader.Controls.Add(proxyBadge,2,0);proxyHeader.Controls.Add(proxyChev,3,0);
        proxyCard.Controls.Add(proxyHeader);
        proxyCard.Controls.Add(new Panel{Height=1,Dock=DockStyle.Top,Margin=new Padding(0,2,0,4),BackColor=cardBorder});
        protection.ForeColor=ink;protection.BackColor=card;protection.Font=headingFont;protection.Margin=new Padding(0,0,0,0);proxyCard.Controls.Add(protection);
        modeHint.ForeColor=muted;modeHint.Font=captionFont;modeHint.Margin=new Padding(0,0,0,2);
        proxyCard.Controls.Add(modeHint);home.Controls.Add(proxyCard);
        protection.CheckedChanged+=(sender,e)=>{
            UpdateModeHint();
            PersistProtectionPreference();
            if(relayReady){Stop();Connect();}
        };
        UpdateModeHint();
        start.Text="Подключить прокси";start.AutoSize=true;start.Padding=new Padding(14,5,14,5);start.MinimumSize=new Size(0,32);start.Margin=new Padding(0,6,0,4);
        start.BackColor=accent;start.ForeColor=Color.White;start.Font=headingFont;start.FlatStyle=FlatStyle.Flat;start.FlatAppearance.BorderSize=0;
        start.Click+=(s,e)=>{
            if(relay!=null || retrying){Disconnect();if(relay!=null)pages.SelectedIndex=0;return;}
            Connect();
        };
        var activity=Page("Подключения");
        var connectionsTitle=Copy("Активные подключения",true);connectionsTitle.Font=new Font("Segoe UI Semibold",14.5F);activity.Controls.Add(connectionsTitle);
        var feed=Card();activity.Controls.Add(feed);connections=new ConnectionPane(feed,card,ink);
        EventHandler openFlows=(s,e)=>{pages.SelectedIndex=2;nextFlows=DateTime.MinValue;};
        var activityCard=Card();activityCard.Padding=new Padding(14,8,14,8);activityCard.ColumnCount=3;activityCard.ColumnStyles.Clear();activityCard.Cursor=Cursors.Hand;
        activityCard.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));activityCard.ColumnStyles.Add(new ColumnStyle(SizeType.Percent,100));activityCard.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        var actIcon=new Glyph(Mark.Arrows,muted);actIcon.Size=new Size(18,18);actIcon.Margin=new Padding(0,3,8,0);
        var actTitle=Copy("Активные подключения",true);actTitle.Margin=new Padding(0,2,4,2);actTitle.Cursor=Cursors.Hand;
        var actChev=Copy("›",false);actChev.Font=new Font("Segoe UI",11F);actChev.Anchor=AnchorStyles.Right;actChev.Margin=new Padding(0,1,0,2);actChev.Cursor=Cursors.Hand;
        activityCard.Click+=openFlows;actIcon.Click+=openFlows;actTitle.Click+=openFlows;actChev.Click+=openFlows;
        activityCard.Controls.Add(actIcon,0,0);activityCard.Controls.Add(actTitle,1,0);activityCard.Controls.Add(actChev,2,0);
        home.Controls.Add(activityCard);
        var vectraCard=Card();vectraCard.Padding=new Padding(14,9,14,9);vectraCard.BackColor=Color.FromArgb(16,33,42);vectraCard.BorderColor=Color.FromArgb(37,93,108);vectraCard.ColumnCount=3;vectraCard.ColumnStyles.Clear();
        vectraCard.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));vectraCard.ColumnStyles.Add(new ColumnStyle(SizeType.Percent,100));vectraCard.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        var vectraGlyph=new Glyph(Mark.Bolt,Color.FromArgb(59,201,219));vectraGlyph.Size=new Size(22,22);vectraGlyph.Anchor=AnchorStyles.None;vectraGlyph.Margin=new Padding(0,0,10,0);
        vectraCard.Controls.Add(vectraGlyph,0,0);
        var vectraTitle=Copy("Vectra Connect",true);vectraTitle.Margin=new Padding(0,0,4,1);
        var vectraSub=Copy("Лучший VPN-сервис для быстрой и стабильной работы",false);vectraSub.Margin=new Padding(0,0,4,0);
        var vectraText=new TableLayoutPanel{AutoSize=true,Dock=DockStyle.Fill,ColumnCount=1,Margin=Padding.Empty,BackColor=Color.Transparent};
        vectraText.ColumnStyles.Add(new ColumnStyle(SizeType.Percent,100));
        vectraText.Controls.Add(vectraTitle);vectraText.Controls.Add(vectraSub);
        vectraCard.Controls.Add(vectraText,1,0);
        var vectraOpen=ActionButton("Открыть",(sender,e)=>{try{Process.Start(new ProcessStartInfo("https://pay.vectra-pro.net/store"){UseShellExecute=true});}catch{}});
        vectraOpen.BackColor=accent;vectraOpen.ForeColor=Color.White;((SoftButton)vectraOpen).BorderColor=Color.FromArgb(59,201,219);vectraOpen.Anchor=AnchorStyles.Right;
        vectraCard.Controls.Add(vectraOpen,2,0);
        home.Controls.Add(vectraCard);
        updateBanner=Card();updateBanner.BackColor=Color.FromArgb(16,33,42);updateBanner.BorderColor=Color.FromArgb(37,93,108);updateBanner.ColumnCount=2;updateBanner.ColumnStyles.Clear();
        updateBanner.ColumnStyles.Add(new ColumnStyle(SizeType.Percent,100));updateBanner.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        updateBannerText=Copy("Доступно обновление",true);updateBannerText.Margin=new Padding(2,4,6,4);
        updateBanner.Controls.Add(updateBannerText,0,0);
        updateBannerButton=ActionButton("Обновить",(sender,e)=>RunAppUpdate("install"));
        updateBannerButton.BackColor=accent;updateBannerButton.ForeColor=Color.White;((SoftButton)updateBannerButton).BorderColor=Color.Transparent;
        updateBanner.Controls.Add(updateBannerButton,1,0);
        updateBanner.Visible=false;home.Controls.Add(updateBanner);
        var actions=new TableLayoutPanel{AutoSize=true,Dock=DockStyle.Fill,ColumnCount=2,Margin=new Padding(0,4,0,0)};
        actions.ColumnStyles.Add(new ColumnStyle(SizeType.Percent,100));actions.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        lastResult.ForeColor=muted;lastResult.Font=captionFont;actions.Controls.Add(lastResult,0,0);
        checkAddress.Text="Проверить адрес";checkAddress.AutoSize=true;checkAddress.FlatStyle=FlatStyle.Flat;
        checkAddress.BackColor=accent;checkAddress.ForeColor=Color.White;checkAddress.Font=headingFont;checkAddress.FlatAppearance.BorderSize=0;checkAddress.Padding=new Padding(13,5,13,5);checkAddress.MinimumSize=new Size(0,32);
        checkAddress.Margin=new Padding(6,2,0,2);checkAddress.Enabled=false;
        checkAddress.Click+=(sender,e)=>{
            if(!relayReady || !checkAddress.Enabled)return;
            try{relay.StandardInput.WriteLine("check");relay.StandardInput.Flush();checkAddress.Enabled=false;checkAddress.Text="Проверяем…";}
            catch(IOException){RelayEnded();}
        };
        actions.Controls.Add(checkAddress,1,0);home.Controls.Add(actions);
        var heading=Copy("Общий прокси",true);heading.Font=new Font("Segoe UI Semibold",14.5F);heading.Margin=new Padding(2,2,2,4);settings.Controls.Add(heading);inputFeedback.ForeColor=Color.FromArgb(255,169,77);settings.Controls.Add(inputFeedback);ProxyInputs(settings,0);
        savedProxiesCard=Card();
        savedProxiesCard.Controls.Add(Copy("Сохранённые прокси",true));
        savedProxiesList=new TableLayoutPanel{AutoSize=true,AutoSizeMode=AutoSizeMode.GrowAndShrink,Dock=DockStyle.Top,ColumnCount=1,Margin=Padding.Empty};
        savedProxiesList.ColumnStyles.Add(new ColumnStyle(SizeType.Percent,100));
        savedProxiesCard.Controls.Add(savedProxiesList);
        savedProxiesCard.Visible=false;
        settings.Controls.Add(savedProxiesCard);
        var buyLinkCard=Card();buyLinkCard.Padding=new Padding(14,8,14,8);buyLinkCard.ColumnCount=3;buyLinkCard.ColumnStyles.Clear();buyLinkCard.Cursor=Cursors.Hand;
        buyLinkCard.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));buyLinkCard.ColumnStyles.Add(new ColumnStyle(SizeType.Percent,100));buyLinkCard.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        var buyIcon=new Glyph(Mark.Globe,Color.FromArgb(59,201,219));buyIcon.Size=new Size(18,18);buyIcon.Margin=new Padding(0,3,8,0);
        var buyLbl=Copy("Купить чистый прокси",true);buyLbl.Margin=new Padding(0,2,4,2);buyLbl.Cursor=Cursors.Hand;
        var buyChev=Copy("›",false);buyChev.Font=new Font("Segoe UI",11F);buyChev.Anchor=AnchorStyles.Right;buyChev.Margin=new Padding(0,1,0,2);buyChev.Cursor=Cursors.Hand;
        EventHandler openBuy=(s,e)=>OpenStoreDetail("proxy");
        buyLinkCard.Click+=openBuy;buyIcon.Click+=openBuy;buyLbl.Click+=openBuy;buyChev.Click+=openBuy;
        buyLinkCard.Controls.Add(buyIcon,0,0);buyLinkCard.Controls.Add(buyLbl,1,0);buyLinkCard.Controls.Add(buyChev,2,0);
        settings.Controls.Add(buyLinkCard);
        urls[0].TextChanged+=(s,e)=>edit.Text=String.IsNullOrWhiteSpace(urls[0].Text)?"Добавить прокси":"Прокси";
        start.Anchor=AnchorStyles.Right;
        var fields=(TableLayoutPanel)paste[0].Parent;
        fields.Controls.Add(start,1,4);
        routeOptions=ActionButton("Отдельные прокси  ▸",(sender,e)=>ShowRouteOptions(!optionalRoutes.Visible));
        routeOptions.Margin=new Padding(0,4,0,4);
        settings.Controls.Add(routeOptions);
        optionalRoutes=Card();settings.Controls.Add(optionalRoutes);
        for(int i=1;i<4;i++){optionalRoutes.Controls.Add(Copy(names[i],true));ProxyInputs(optionalRoutes,i);}
        optionalRoutes.Controls.Add(allowMismatch);optionalRoutes.Visible=false;
        var appSettings=Page("Настройки");
        var appSettingsTitle=Copy("Настройки",true);appSettingsTitle.Font=new Font("Segoe UI Semibold",14.5F);appSettingsTitle.Margin=new Padding(2,2,2,6);appSettings.Controls.Add(appSettingsTitle);
        dns.Text="Убрать прежнее правило доменов";dns.AutoSize=true;
        dns.Visible=!smoke && DomainRulesPresent() && relay==null && !retrying;
        dns.Click+=(sender,e)=>{try{SetDomains(false);try{if(File.Exists(ownedDomains))File.Delete(ownedDomains);}catch{}dns.Visible=false;SyncWebUi(true);}catch{State("Windows не сняла правило доменов.",false);}};
        appSettings.Controls.Add(dns);
        var patchCard=Card();patchCard.ColumnCount=2;patchCard.ColumnStyles.Clear();
        patchCard.ColumnStyles.Add(new ColumnStyle(SizeType.Percent,100));patchCard.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        var patchLeft=new TableLayoutPanel{AutoSize=true,Dock=DockStyle.Fill,ColumnCount=1,Margin=Padding.Empty,BackColor=Color.Transparent};
        patchLeft.ColumnStyles.Add(new ColumnStyle(SizeType.Percent,100));
        patchLeft.Controls.Add(Copy("Патч Antigravity",true));
        patchState.Font=captionFont;patchState.Margin=new Padding(2,1,2,2);
        patchLeft.Controls.Add(patchState);
        patchError.Font=captionFont;
        patchLeft.Controls.Add(patchError);
        patchCard.Controls.Add(patchLeft,0,0);
        patchButton=ActionButton("Проверить",(sender,e)=>{});
        patchButton.Anchor=AnchorStyles.Right;patchButton.Enabled=false;
        patchButton.Click+=(sender,e)=>{if(!patchBusy)RunAntigravity(patchButton.Text=="Восстановить"?"restore":patchButton.Text=="Повторить"?"status":"patch");};
        patchCard.Controls.Add(patchButton,1,0);
        appSettings.Controls.Add(patchCard);
        var updateCard=Card();updateCard.ColumnCount=2;updateCard.ColumnStyles.Clear();
        updateCard.ColumnStyles.Add(new ColumnStyle(SizeType.Percent,100));updateCard.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        var updateLeft=new TableLayoutPanel{AutoSize=true,Dock=DockStyle.Fill,ColumnCount=1,Margin=Padding.Empty,BackColor=Color.Transparent};
        updateLeft.ColumnStyles.Add(new ColumnStyle(SizeType.Percent,100));
        updateLeft.Controls.Add(Copy("Обновления Guard",true));
        updateState.Font=captionFont;updateState.Text="Версия "+Application.ProductVersion;updateState.Margin=new Padding(2,1,2,2);
        updateLeft.Controls.Add(updateState);
        updateCard.Controls.Add(updateLeft,0,0);
        updateButton=ActionButton("Проверить",(sender,e)=>RunAppUpdate(String.IsNullOrEmpty(availableVersion)?"check":"install"));
        updateButton.Anchor=AnchorStyles.Right;
        updateCard.Controls.Add(updateButton,1,0);
        appSettings.Controls.Add(updateCard);
        var diagCard=Card();diagCard.ColumnCount=2;diagCard.ColumnStyles.Clear();
        diagCard.ColumnStyles.Add(new ColumnStyle(SizeType.Percent,100));diagCard.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        var diagLeft=new TableLayoutPanel{AutoSize=true,Dock=DockStyle.Fill,ColumnCount=1,Margin=Padding.Empty,BackColor=Color.Transparent};
        diagLeft.ColumnStyles.Add(new ColumnStyle(SizeType.Percent,100));
        diagLeft.Controls.Add(Copy("Сообщить о проблеме",true));
        diagLeft.Controls.Add(Copy("Отправляет диагностику сети и Guard без паролей и переписок",false));
        diagCard.Controls.Add(diagLeft,0,0);
        var diagBtn=ActionButton("Отправить",(s,e)=>RunDiagnostics("send","",""));
        diagBtn.Anchor=AnchorStyles.Right;
        diagCard.Controls.Add(diagBtn,1,0);
        appSettings.Controls.Add(diagCard);
        var quitBtn=ActionButton("Завершить AI Exit Guard",(s,e)=>{quitting=true;Close();});
        quitBtn.Margin=new Padding(0,8,0,0);
        appSettings.Controls.Add(quitBtn);
        var storePage=Page("Магазин");
        var storeTitle=Copy("Магазин",true);storeTitle.Font=new Font("Segoe UI Semibold",15F);storeTitle.Margin=new Padding(2,2,2,6);
        storePage.Controls.Add(storeTitle);
        var storeGroup=Card();storeGroup.Padding=new Padding(14,4,14,4);
        storeGroup.Controls.Add(StoreMenuRow(Mark.Globe,Color.FromArgb(59,201,219),"Чистый прокси","Статический IP без скачков и банов",null,(s,e)=>OpenStoreDetail("proxy")));
        storeGroup.Controls.Add(new Panel{Height=1,Dock=DockStyle.Top,Margin=new Padding(0,2,0,2),BackColor=cardBorder});
        storeGroup.Controls.Add(StoreMenuRow(Mark.Bolt,Color.FromArgb(151,117,250),"Карта Vectra Pay","Для оплаты Claude, ChatGPT и Cursor",null,(s,e)=>OpenStoreDetail("card")));
        storeGroup.Controls.Add(new Panel{Height=1,Dock=DockStyle.Top,Margin=new Padding(0,2,0,2),BackColor=cardBorder});
        storeGroup.Controls.Add(StoreMenuRow(Mark.Stars,Color.FromArgb(240,140,0),"Аккаунт Claude","Верифицированный · можно сразу с IP",null,(s,e)=>OpenStoreDetail("claude")));
        storePage.Controls.Add(storeGroup);
        var purchasesGroup=Card();purchasesGroup.Padding=new Padding(14,4,14,4);
        storePurchasesCount=Copy("",false);storePurchasesCount.Anchor=AnchorStyles.Right;storePurchasesCount.Margin=new Padding(0,2,4,2);
        purchasesGroup.Controls.Add(StoreMenuRow(Mark.CheckCircle,Color.FromArgb(18,184,134),"Мои покупки","Карты, аккаунты и прокси",storePurchasesCount,(s,e)=>OpenStoreDetail("purchases")));
        storePage.Controls.Add(purchasesGroup);
        var storeDetailPage=Page("Детали");
        storeDetailHost=new TableLayoutPanel{AutoSize=true,AutoSizeMode=AutoSizeMode.GrowAndShrink,Dock=DockStyle.Top,ColumnCount=1,Margin=Padding.Empty,BackColor=Color.Transparent};
        storeDetailHost.ColumnStyles.Add(new ColumnStyle(SizeType.Percent,100));
        storeDetailPage.Controls.Add(storeDetailHost);
        LoadStorePurchases();
        LoadStoreAuth();
        LoadSavedProxies();
        LoadDismissedStoreProxies();
        SyncPurchasedProxiesToSaved();
        if(!smokeMode)LoadPendingOrder();
        Shown+=(sender,e)=>{if(!smokeMode){RunAppUpdate("check");RefreshStoreCatalog();if(storeAuth!=null)SyncVectraPurchases(true);}};
        pages.SelectedIndexChanged+=(sender,e)=>{if(pages.SelectedIndex==3){dns.Visible=!smokeMode && DomainRulesPresent() && relay==null && !retrying;if(!patchBusy)RunAntigravity("status");}};
        ShowIdle("Выключен");
        tray.Visible=true; tray.MouseClick+=(s,e)=>{if(e.Button==MouseButtons.Left)ShowWindow();};
        customAppIcon=CreateAppIcon();
        this.Icon=customAppIcon;
        SetTrayMood("off");
        var menu=new ContextMenuStrip();menu.Items.Add("Открыть",null,(s,e)=>ShowWindow());
        menu.Items.Add("Активные подключения",(Image)null,(s,e)=>{ShowWindow();openFlows(s,e);});menu.Items.Add("Выход",null,(s,e)=>{quitting=true;Close();});tray.ContextMenuStrip=menu;
        FormClosing+=(s,e)=>{if(!quitting && e.CloseReason==CloseReason.UserClosing){e.Cancel=true;Hide();return;}
            if(e.CloseReason==CloseReason.WindowsShutDown)return;
            if(ProxyOnly && !ReleaseDomains()){quitting=false;e.Cancel=true;ShowWindow();}};
        FormClosed+=(s,e)=>{timer.Stop();if(storePollTimer!=null){storePollTimer.Stop();storePollTimer.Dispose();storePollTimer=null;}if(storeAuthPollTimer!=null){storeAuthPollTimer.Stop();storeAuthPollTimer.Dispose();storeAuthPollTimer=null;}Stop();if(webView!=null){try{webView.Dispose();}catch{}webView=null;}tray.Dispose();if(customTrayIcon!=null)customTrayIcon.Dispose();if(customAppIcon!=null)customAppIcon.Dispose();detail.Dispose();precheckGate.Dispose();};
        timer.Interval=350;timer.Tick+=(s,e)=>{Poll();SyncWebUi(false);};timer.Start();
        State("Откройте настройки, чтобы подключить прокси.",false);
        loadingSaved=true;
        try {
            if(File.Exists(saved)) {
                try {
                    byte[] bytes=ProtectedData.Unprotect(File.ReadAllBytes(saved),null,DataProtectionScope.CurrentUser);
                    var r=json.Deserialize<Route[]>(Encoding.UTF8.GetString(bytes));
                    if(r==null || r.Length!=4)throw new InvalidDataException();
                    for(int i=0;i<4;i++){urls[i].Text=r[i].Address;pins[i]=r[i].IP;reveal[i].Checked=String.IsNullOrEmpty(r[i].Address);}
                    allowMismatch.Checked=r[0].AllowGoogleCountryMismatch;protection.Checked=!r[0].ProxyOnly;
                    if(!File.Exists(Path.Combine(dataDirectory,"paused")))Shown+=(s,e)=>Connect();
                }catch{State("Не удалось прочитать сохранённые прокси.",false);}
            }
            if(File.Exists(protectionPrefFile)) {
                try { protection.Checked=File.ReadAllText(protectionPrefFile).Trim()=="1"; }catch{}
            }
        }finally{loadingSaved=false;}
        UpdateModeHint();
        InitWebUi(dataDirectory);
        ResumeLayout(true);
    }
    static string BuildVectraFontCss(){
        var specs=new[]{
            new[]{"vectra-font-montserrat-400.woff2","Montserrat","400"},
            new[]{"vectra-font-montserrat-500.woff2","Montserrat","500"},
            new[]{"vectra-font-montserrat-600.woff2","Montserrat","600"},
            new[]{"vectra-font-montserrat-700.woff2","Montserrat","700"},
            new[]{"vectra-font-unbounded-700.woff2","Unbounded","700"}
        };
        var asm=Assembly.GetExecutingAssembly();
        var sb=new StringBuilder();
        foreach(var spec in specs){
            using(var st=asm.GetManifestResourceStream(spec[0])){
                if(st==null)continue;
                using(var ms=new MemoryStream()){
                    st.CopyTo(ms);
                    sb.Append("@font-face{font-family:'").Append(spec[1])
                      .Append("';font-style:normal;font-weight:").Append(spec[2])
                      .Append(";font-display:swap;src:url(data:font/woff2;base64,")
                      .Append(Convert.ToBase64String(ms.ToArray())).Append(") format('woff2');}\n");
                }
            }
        }
        return sb.ToString();
    }
    async void InitWebUi(string dataDirectory){
        try{
            webView=new WebView2{Dock=DockStyle.Fill,Visible=false,DefaultBackgroundColor=Color.FromArgb(13,17,23)};
            Controls.Add(webView);
            webView.BringToFront();
            string udfs=Path.Combine(dataDirectory,"webview2");
            var opts=smokeMode?new CoreWebView2EnvironmentOptions("--disable-gpu"):null;
            var env=await CoreWebView2Environment.CreateAsync(null,udfs,opts);
            await webView.EnsureCoreWebView2Async(env);
            if(IsDisposed || Disposing){webInitDone.TrySetResult(false);return;}
            var s=webView.CoreWebView2.Settings;
            s.AreDefaultContextMenusEnabled=false;
            s.AreDevToolsEnabled=false;
            s.IsStatusBarEnabled=false;
            s.IsZoomControlEnabled=false;
            webView.CoreWebView2.WebMessageReceived+=(sender,args)=>{
                try{HandleWebMessage(args.WebMessageAsJson);}catch{}
            };
            string html="";
            using(var stream=Assembly.GetExecutingAssembly().GetManifestResourceStream("guard-ui.html"))
            using(var reader=new StreamReader(stream,Encoding.UTF8))
                html=reader.ReadToEnd();
            html=html.Replace("/*__VECTRA_FONTS__*/",BuildVectraFontCss());
            webView.NavigateToString(html);
        }catch(Exception ex){
            webInitError=ex.ToString();
            if(webView!=null && !webView.IsDisposed)webView.Visible=false;
            webInitDone.TrySetResult(false);
        }
    }
    string CurrentPageKey(){
        switch(pages.SelectedIndex){
            case 1:return "proxy";
            case 2:return "connections";
            case 3:return "settings";
            case 4:return "store";
            case 5:return "store-detail";
            default:return "home";
        }
    }
    void SyncWebUi(bool force){
        if(!webReady || webView==null || webView.IsDisposed || webView.CoreWebView2==null)return;
        try{
            long nowUnix=(long)(DateTime.UtcNow-new DateTime(1970,1,1,0,0,0,DateTimeKind.Utc)).TotalSeconds;
            bool vpnActive=HasActiveVpn();
            string proxyHealth=ComputeProxyHealth(nowUnix);
            bool routing=ProxyOnly && relayReady;
            bool danger=leases!=null && leases.Values.Any(r=>r.HighRisk && r.Until==0);
            bool closed=relay!=null && leases!=null && status.Text.StartsWith("Доступно сервисов: 0 из 3",StringComparison.Ordinal);
            bool open=verdict.Text=="Можно работать";
            string tone="neutral";
            string icon="shield";
            if(routing && danger){tone="bad";icon="warn";}
            else if(routing && proxyHealth=="authError"){tone="bad";icon="warn";}
            else if(routing && (proxyHealth=="unreachable" || proxyHealth=="degraded")){tone="warn";icon="warn";}
            else if(routing && proxyHealth=="reputationOnly"){tone="ok";icon="check";}
            else if(routing){tone="neutral";icon="globe";}
            else if(relay==null && !retrying){tone="neutral";icon="shield";}
            else if(open){tone="ok";icon="check";}
            else if(closed){tone="bad";icon="warn";}
            else{tone="warn";icon="warn";}

            var svcList=new List<object>();
            var overrideList=new List<object>();
            for(int i=0;i<3;i++){
                string svcName=names[i+1];
                string st=outcomes[i].Text;
                string stTone="muted";
                if(st.Contains("Можно") || st.Contains("Низкий"))stTone="ok";
                else if(st.Contains("замечание"))stTone="warn";
                else if(st.Contains("Закрыт") || st.Contains("Высокий"))stTone="bad";
                Reading r=null;
                if(leases!=null)leases.TryGetValue(svcName,out r);
                string slotUrl=(urls[i+1].Text??"").Trim();
                bool hasDedicated=!String.IsNullOrEmpty(slotUrl);
                string routeKind=hasDedicated?"Свой прокси":"Общий прокси";
                string slotScheme=hasDedicated?NormalizeScheme(schemes[i+1].Selected):"";
                string slotHp=hasDedicated?ExtractHostPort(slotUrl):"";
                var slotMatch=hasDedicated?FindSavedByHostPort(slotHp):null;
                string slotCountry=slotMatch!=null?(slotMatch.Country??""):"";
                if(hasDedicated){
                    overrideList.Add(new Dictionary<string,object>{
                        {"service",svcName},
                        {"scheme",slotScheme},
                        {"hostPort",slotHp},
                        {"country",slotCountry}
                    });
                }
                string ipVal=r!=null && !String.IsNullOrEmpty(r.IP)?r.IP:(String.IsNullOrEmpty(pins[i+1])?(pins[0]??""):pins[i+1]);
                svcList.Add(new Dictionary<string,object>{
                    {"name",svcName},{"status",st},{"tone",stTone},
                    {"reason",reasons[i].Visible?reasons[i].Text:""},
                    {"routeKind",routeKind},
                    {"hasDedicatedProxy",hasDedicated},
                    {"slotScheme",slotScheme},
                    {"slotHostPort",slotHp},
                    {"slotCountry",slotCountry},
                    {"ip",ipVal??""},
                    {"country",r!=null?(r.Country??""):""},
                    {"traceCountry",r!=null?(r.TraceCountry??""):""},
                    {"network",r!=null?(r.Network??""):""},
                    {"trust",r!=null?(r.Trust??""):""},
                    {"risk",r!=null?(r.Risk??""):""},
                    {"detail",r!=null?(r.Detail??""):""},
                    {"riskDetail",r!=null?(r.RiskDetail??""):""},
                    {"infoDetail",r!=null?(r.InfoDetail??""):""}
                });
            }
            var slotList=new List<object>();
            for(int i=0;i<4;i++){
                slotList.Add(new Dictionary<string,object>{
                    {"name",names[i]},
                    {"scheme",schemes[i].Selected},
                    {"url",urls[i].Text},
                    {"byField",byField[i].Checked},
                    {"address",addresses[i].Text},
                    {"login",logins[i].Text},
                    {"password",passwords[i].Text},
                    {"reveal",reveal[i].Checked}
                });
            }
            string commonUrl=(urls[0].Text??"").Trim();
            bool hasCommon=!String.IsNullOrEmpty(commonUrl);
            string commonScheme=hasCommon?NormalizeScheme(schemes[0].Selected):"";
            string commonHp=hasCommon?ExtractHostPort(commonUrl):"";
            var commonSaved=hasCommon?FindSavedByHostPort(commonHp):null;
            string commonCountry=commonSaved!=null?(commonSaved.Country??""):"";
            string commonIp=pins[0]??"";
            if(leases!=null){
                for(int i=0;i<3;i++){
                    if(!String.IsNullOrWhiteSpace(urls[i+1].Text))continue;
                    Reading cr=null;
                    if(leases.TryGetValue(names[i+1],out cr) && cr!=null){
                        if(String.IsNullOrEmpty(commonIp) && !String.IsNullOrEmpty(cr.IP))commonIp=cr.IP;
                        if(String.IsNullOrEmpty(commonCountry) && !String.IsNullOrEmpty(cr.Country))commonCountry=cr.Country;
                        else if(String.IsNullOrEmpty(commonCountry) && !String.IsNullOrEmpty(cr.TraceCountry))commonCountry=cr.TraceCountry;
                    }
                }
            }
            var commonProxyObj=new Dictionary<string,object>{
                {"configured",hasCommon},
                {"scheme",commonScheme},
                {"hostPort",commonHp},
                {"country",commonCountry},
                {"ip",commonIp},
                {"title",commonSaved!=null?SavedProxyTitle(commonSaved):(String.IsNullOrEmpty(commonCountry)?commonHp:(commonCountry+" · "+commonHp))}
            };
            var savedList=new List<object>();
            for(int si=0;si<savedProxies.Count;si++){
                var sp=savedProxies[si];
                if(sp==null)continue;
                string spScheme=NormalizeScheme(sp.Scheme);
                string spHp=ExtractHostPort(sp.Line);
                var slotsUsing=new List<string>();
                for(int k=0;k<4;k++){
                    string su=(urls[k].Text??"").Trim();
                    if(String.IsNullOrEmpty(su))continue;
                    if(!String.IsNullOrEmpty(spHp) && String.Equals(ExtractHostPort(su),spHp,StringComparison.OrdinalIgnoreCase) && String.Equals(NormalizeScheme(schemes[k].Selected),spScheme,StringComparison.OrdinalIgnoreCase)){
                        slotsUsing.Add(names[k]);
                    }
                }
                string preKey=PrecheckKeyForSaved(sp);
                object precheckObj=null;
                if(!String.IsNullOrEmpty(preKey) && proxyPrechecks.ContainsKey(preKey))precheckObj=proxyPrechecks[preKey];
                else if(!String.IsNullOrEmpty(sp.Id) && proxyPrechecks.ContainsKey("id:"+sp.Id))precheckObj=proxyPrechecks["id:"+sp.Id];
                savedList.Add(new Dictionary<string,object>{
                    {"id",sp.Id??""},
                    {"title",SavedProxyTitle(sp)},
                    {"country",sp.Country??""},
                    {"scheme",spScheme},
                    {"hostPort",spHp},
                    {"fromStore",sp.FromStore},
                    {"expiresAt",sp.ExpiresAt??""},
                    {"activeSlots",slotsUsing},
                    {"precheck",precheckObj},
                    {"precheckKey",preKey}
                });
            }
            var prechecksCopy=new Dictionary<string,object>();
            foreach(var kv in proxyPrechecks)prechecksCopy[kv.Key]=kv.Value;
            var precheckBusyList=new List<string>(precheckBusyKeys);
            var purchaseList=new List<object>();
            foreach(var pr in storePurchases){
                if(pr==null)continue;
                string effOrderId=!String.IsNullOrEmpty(pr.OrderId)?pr.OrderId:(pr.Id!=null && pr.Id.StartsWith("ord_")?pr.Id:"");
                purchaseList.Add(new Dictionary<string,object>{
                    {"id",pr.Id??""},{"kind",pr.Kind??""},{"title",pr.Title??"Покупка"},
                    {"country",pr.Country??""},{"expiresAt",pr.ExpiresAt??""},
                    {"cardNumber",pr.CardNumber??""},{"cardExp",pr.CardExp??""},
                    {"cardCvc",pr.CardCvc??""},{"billingAddress",pr.BillingAddress??""},
                    {"amountUsd",pr.AmountUsd},
                    {"accountEmail",pr.AccountEmail??""},{"accountPass",pr.AccountPass??""},
                    {"proxyLine",pr.ProxyLine??""},{"bindService",pr.BindService??""},
                    {"orderId",effOrderId},{"renewable",pr.Renewable || (!String.IsNullOrEmpty(effOrderId) && pr.Kind=="proxy")},
                    {"reloadable",pr.Reloadable}
                });
            }
            var cardStatesCopy=new Dictionary<string,object>();
            foreach(var kv in storeCardStates)cardStatesCopy[kv.Key]=kv.Value;
            string patchTone="muted";
            if(patchStateCode=="patched")patchTone="ok";
            else if(patchStateCode=="partial" || patchStateCode=="unsupported" || patchStateCode=="error" || patchState.ForeColor.R>200)patchTone="warn";

            var payload=new Dictionary<string,object>{
                {"page",!String.IsNullOrEmpty(selectedService) && pages.SelectedIndex==0?"service":CurrentPageKey()},
                {"selectedService",selectedService},
                {"autostart",ReadAutostart()},
                {"storeDetail",currentStoreDetail},
                {"version",Application.ProductVersion},
                {"verdict",verdict.Text},
                {"verdictTone",tone},
                {"verdictIcon",icon},
                {"status",status.Text},
                {"proxyTitle",String.IsNullOrWhiteSpace(urls[0].Text)?"Добавить прокси":"Прокси"},
                {"hasConfiguredProxy",hasCommon},
                {"commonProxy",commonProxyObj},
                {"serviceOverrides",overrideList},
                {"proxyBadge",proxyBadge.Text},
                {"proxyHealth",proxyHealth},
                {"vpnActive",vpnActive},
                {"proxyExclusionIps",CollectProxyExclusionIps()},
                {"diagnosticChain",BuildDiagnosticChain(nowUnix,proxyHealth,vpnActive)},
                {"protection",protection.Checked},
                {"protectionEnabled",protection.Enabled},
                {"modeHint",modeHint.Text},
                {"lastResult",lastResult.Text},
                {"checkEnabled",checkAddress.Enabled},
                {"checkText",checkAddress.Text},
                {"services",svcList},
                {"proxySlots",slotList},
                {"inputsEnabled",urls[0].Enabled},
                {"startEnabled",start.Enabled},
                {"startText",start.Text},
                {"relayActive",relay!=null || retrying},
                {"inputFeedback",inputFeedback.Visible?inputFeedback.Text:""},
                {"svcAssignSeq",svcAssignSeq},
                {"svcAssignOk",svcAssignOk},
                {"savedProxies",savedList},
                {"proxyPrechecks",prechecksCopy},
                {"precheckBusy",precheckBusyList},
                {"showRouteOptions",optionalRoutes.Visible},
                {"allowMismatch",allowMismatch.Checked},
                {"flows",connections!=null?connections.SnapshotRows():new List<Dictionary<string,string>>()},
                {"dnsNote",connections!=null?connections.NoteText:""},
                {"dnsCleanupVisible",dns.Visible},
                {"patch",new Dictionary<string,object>{
                    {"status",patchState.Text},{"tone",patchTone},
                    {"summary",patchSummary},
                    {"error",patchError.Visible?patchError.Text:""},
                    {"button",patchButton.Text},{"enabled",patchButton.Enabled},{"busy",patchBusy}
                }},
                {"update",new Dictionary<string,object>{
                    {"available",!String.IsNullOrEmpty(availableVersion)},
                    {"latest",availableVersion},
                    {"status",updateState.Text},
                    {"button",updateButton.Text},
                    {"busy",updateBusy}
                }},
                {"diag",new Dictionary<string,object>{
                    {"busy",diagBusy},
                    {"state",diagState},
                    {"reportId",diagReportId},
                    {"detail",diagDetail},
                    {"hasReport",!String.IsNullOrEmpty(lastDiagJson)}
                }},
                {"purchases",purchaseList},
                {"storeProducts",storeCatalog},
                {"storeBusy",storeBusy},
                {"storeSwitching",storeSwitchingProto},
                {"storeRedeeming",storeRedeeming},
                {"cardStates",cardStatesCopy},
                {"storeStatus",storeStatusMessage},
                {"storePendingOrderId",storePendingOrderId},
                {"storePendingPaymentUrl",storePendingPaymentUrl},
                {"storeAuth",new Dictionary<string,object>{
                    {"signedIn",storeAuth!=null && !String.IsNullOrEmpty(storeAuth.Token)},
                    {"displayName",storeAuth!=null?(storeAuth.DisplayName??""):""},
                    {"busy",storeAuthBusy},
                    {"syncing",storeSyncing}
                }}
            };
            string text=json.Serialize(payload);
            if(!force && text==lastWebPayload)return;
            lastWebPayload=text;
            webView.CoreWebView2.PostWebMessageAsJson(text);
        }catch{}
    }
    void HandleWebMessage(string raw){
        var msg=json.Deserialize<Dictionary<string,object>>(raw);
        if(msg==null || !msg.ContainsKey("type"))return;
        string type=Convert.ToString(msg["type"]);
        int idx=msg.ContainsKey("idx") && msg["idx"]!=null?Convert.ToInt32(msg["idx"]):0;
        switch(type){
            case "ready":
                webReady=true;
                if(webView!=null && !webView.IsDisposed)webView.Visible=true;
                SyncWebUi(true);
                webInitDone.TrySetResult(true);
                break;
            case "nav":{
                selectedService="";
                inputFeedback.Visible=false;inputFeedback.Text="";
                string p=msg.ContainsKey("page")?Convert.ToString(msg["page"]):"home";
                if(p=="proxy")pages.SelectedIndex=1;
                else if(p=="connections"){pages.SelectedIndex=2;nextFlows=DateTime.MinValue;}
                else if(p=="settings")pages.SelectedIndex=3;
                else if(p=="store"){pages.SelectedIndex=4;RefreshStoreCatalog();if(storeAuth!=null)SyncVectraPurchases(true);}
                else pages.SelectedIndex=0;
                SyncWebUi(true);
                break;
            }
            case "open-service":{
                selectedService=msg.ContainsKey("service")?Convert.ToString(msg["service"]):"";
                inputFeedback.Visible=false;inputFeedback.Text="";
                pages.SelectedIndex=0;
                SyncWebUi(true);
                break;
            }
            case "open-proxy":{
                selectedService="";
                inputFeedback.Visible=false;inputFeedback.Text="";
                pages.SelectedIndex=1;
                SyncWebUi(true);
                break;
            }
            case "open-proxy-routes":{
                selectedService="";
                inputFeedback.Visible=false;inputFeedback.Text="";
                pages.SelectedIndex=1;
                ShowRouteOptions(true);
                SyncWebUi(true);
                break;
            }
            case "open-pending-payment":{
                if(IsSafeExternalUrl(storePendingPaymentUrl)){
                    try{Process.Start(new ProcessStartInfo(storePendingPaymentUrl){UseShellExecute=true});}catch{}
                }
                break;
            }
            case "cancel-store-order":{
                ClearPendingOrder();
                storeStatusMessage="";
                SyncWebUi(true);
                break;
            }
            case "toggle-autostart":{
                SetAutostart(!ReadAutostart());
                SyncWebUi(true);
                break;
            }
            case "open-store":{
                string kind=msg.ContainsKey("kind")?Convert.ToString(msg["kind"]):"proxy";
                currentStoreDetail=kind;
                RefreshStoreCatalog();
                if(kind=="purchases"){
                    foreach(var pr in storePurchases){
                        if(pr!=null && String.Equals(pr.Kind,"vectra_card",StringComparison.OrdinalIgnoreCase)){
                            string coid=!String.IsNullOrEmpty(pr.OrderId)?pr.OrderId:(pr.Id!=null && pr.Id.StartsWith("ord_")?pr.Id:"");
                            if(!String.IsNullOrEmpty(coid))RefreshStoreCardState(coid);
                        }
                    }
                }
                OpenStoreDetail(kind);
                SyncWebUi(true);
                break;
            }
            case "store-order":{
                var orderReq=new Dictionary<string,object>();
                foreach(var kv in msg){
                    if(kv.Key!="type")orderReq[kv.Key]=kv.Value;
                }
                CreateStoreOrder(orderReq);
                break;
            }
            case "vectra-login":
            case "store-auth-start":
                StartVectraAuth();
                break;
            case "store-auth-sync":
                SyncVectraPurchases(false);
                break;
            case "store-auth-logout":
                LogoutVectra();
                break;
            case "store-switch-protocol":{
                string oid=msg.ContainsKey("orderId")?Convert.ToString(msg["orderId"]):"";
                string proto=msg.ContainsKey("protocol")?Convert.ToString(msg["protocol"]):"socks5";
                SwitchStoreProxyProtocol(oid,proto);
                break;
            }
            case "store-card-refresh":{
                string oid=msg.ContainsKey("orderId")?Convert.ToString(msg["orderId"]):"";
                RefreshStoreCardState(oid);
                break;
            }
            case "store-redeem":{
                string code=msg.ContainsKey("code")?Convert.ToString(msg["code"]):"";
                RedeemDigisellerCode(code);
                break;
            }
            case "connect-purchased":{
                string line=msg.ContainsKey("proxyLine")?Convert.ToString(msg["proxyLine"]):"";
                string country=msg.ContainsKey("country")?Convert.ToString(msg["country"]):"";
                string bindSvc=msg.ContainsKey("bindService")?Convert.ToString(msg["bindService"]):"";
                if(!String.IsNullOrEmpty(line))AddPurchasedProxy(country,line,bindSvc);
                break;
            }
            case "toggle-protection":
                if(protection.Enabled){protection.Checked=!protection.Checked;SyncWebUi(true);}
                break;
            case "open-vectra":
                try{Process.Start(new ProcessStartInfo("https://pay.vectra-pro.net/store"){UseShellExecute=true});}catch{}
                break;
            case "check-address":
                if(relayReady && checkAddress.Enabled){
                    try{relay.StandardInput.WriteLine("check");relay.StandardInput.Flush();checkAddress.Enabled=false;checkAddress.Text="Проверяем…";SyncWebUi(true);}
                    catch(IOException){RelayEnded();}
                }
                break;
            case "set-scheme":
                if(idx>=0 && idx<4 && msg.ContainsKey("scheme")){
                    if(!urls[idx].Enabled)break;
                    schemes[idx].Selected=Convert.ToString(msg["scheme"]);proxyPrechecks.Remove("slot:"+idx);SyncWebUi(true);
                }
                break;
            case "set-byfield":
                if(idx>=0 && idx<4 && msg.ContainsKey("value")){
                    if(!urls[idx].Enabled)break;
                    byField[idx].Checked=Convert.ToBoolean(msg["value"]);SyncWebUi(true);
                }
                break;
            case "set-reveal":
                if(idx>=0 && idx<4 && msg.ContainsKey("value")){reveal[idx].Checked=Convert.ToBoolean(msg["value"]);SyncWebUi(true);}
                break;
            case "set-url":
                if(idx>=0 && idx<4 && msg.ContainsKey("value")){
                    if(!urls[idx].Enabled)break;
                    urls[idx].Text=Convert.ToString(msg["value"]);proxyPrechecks.Remove("slot:"+idx);SyncWebUi(false);
                }
                break;
            case "set-field":
                if(idx>=0 && idx<4 && msg.ContainsKey("field") && msg.ContainsKey("value")){
                    if(!urls[idx].Enabled)break;
                    string f=Convert.ToString(msg["field"]);
                    string v=Convert.ToString(msg["value"]);
                    if(f=="address")addresses[idx].Text=v;
                    else if(f=="login")logins[idx].Text=v;
                    else if(f=="password")passwords[idx].Text=v;
                    proxyPrechecks.Remove("slot:"+idx);
                }
                break;
            case "paste-proxy":
                if(idx>=0 && idx<4){
                    if(!urls[idx].Enabled)break;
                    paste[idx].PerformClick();proxyPrechecks.Remove("slot:"+idx);SyncWebUi(true);
                }
                break;
            case "toggle-connect":
                start.PerformClick();SyncWebUi(true);
                break;
            case "use-saved":{
                string id=msg.ContainsKey("id")?Convert.ToString(msg["id"]):"";
                var item=savedProxies.FirstOrDefault(p=>p!=null && p.Id==id);
                if(item!=null && !checkingProxy){
                    bool wasActive=relay!=null || retrying;
                    bool wantConnect=wasActive || pages.SelectedIndex==0 || (msg.ContainsKey("connect") && msg["connect"]!=null && Convert.ToBoolean(msg["connect"]));
                    ProxySlotsSnapshot prevSnap=wasActive?CaptureSlotsSnapshot():null;
                    if(wasActive){Stop();retrying=false;}
                    SetSlotProxy(0,item.Scheme,item.Line);
                    pins[0]="";
                    proxyPrechecks.Remove("slot:0");
                    SyncWebUi(true);
                    if(wantConnect)ConnectWithFallbackAsync(prevSnap,wasActive);
                }
                break;
            }
            case "assign-service-proxy":{
                string svc=msg.ContainsKey("service")?Convert.ToString(msg["service"]):"";
                string id=msg.ContainsKey("id")?Convert.ToString(msg["id"]):"";
                string pLine=msg.ContainsKey("proxyLine")?Convert.ToString(msg["proxyLine"]):"";
                string pScheme=msg.ContainsKey("scheme")?Convert.ToString(msg["scheme"]):"";
                string pCountry=msg.ContainsKey("country")?Convert.ToString(msg["country"]):"";
                AssignServiceProxy(svc,id,pScheme,pLine,pCountry);
                break;
            }
            case "assign-service-common":{
                string svc=msg.ContainsKey("service")?Convert.ToString(msg["service"]):"";
                AssignServiceCommon(svc);
                break;
            }
            case "precheck-saved":
            case "precheck-proxy":{
                string id=msg.ContainsKey("id") && msg["id"]!=null?Convert.ToString(msg["id"]):"";
                int slotIdx=msg.ContainsKey("idx") && msg["idx"]!=null?Convert.ToInt32(msg["idx"]):-1;
                string pScheme=msg.ContainsKey("scheme") && msg["scheme"]!=null?Convert.ToString(msg["scheme"]):"";
                string pLine=msg.ContainsKey("line") && msg["line"]!=null?Convert.ToString(msg["line"]):"";
                string customKey=msg.ContainsKey("key") && msg["key"]!=null?Convert.ToString(msg["key"]):"";
                RunProxyPrecheckAsync(id,slotIdx,pScheme,pLine,customKey);
                break;
            }
            case "precheck-all":
                RunPrecheckAll();
                break;
            case "copy-saved":{
                string id=msg.ContainsKey("id")?Convert.ToString(msg["id"]):"";
                var item=savedProxies.FirstOrDefault(p=>p!=null && p.Id==id);
                if(item!=null){try{Clipboard.SetText(item.Scheme.ToLowerInvariant()+"://"+item.Line);}catch{}}
                break;
            }
            case "del-saved":{
                string id=msg.ContainsKey("id")?Convert.ToString(msg["id"]):"";
                for(int di=0;di<savedProxies.Count;di++){
                    if(savedProxies[di]!=null && savedProxies[di].Id==id)DismissSavedProxy(savedProxies[di]);
                }
                savedProxies.RemoveAll(p=>p==null || p.Id==id);proxyPrechecks.Remove("id:"+id);PersistSavedProxies();RenderSavedProxies();SyncWebUi(true);
                break;
            }
            case "toggle-routes":
                ShowRouteOptions(!optionalRoutes.Visible);SyncWebUi(true);
                break;
            case "set-mismatch":
                if(!allowMismatch.Enabled)break;
                if(msg.ContainsKey("value")){allowMismatch.Checked=Convert.ToBoolean(msg["value"]);SyncWebUi(true);}
                break;
            case "clear-dns":
                dns.PerformClick();SyncWebUi(true);
                break;
            case "patch-run":
                if(!patchBusy && patchButton.Enabled)RunAntigravity(patchButton.Text=="Восстановить"?"restore":patchButton.Text=="Повторить"?"status":"patch");
                break;
            case "update-check":
                RunAppUpdate("check");
                break;
            case "update-install":
                RunAppUpdate("install");
                break;
            case "copy-text":
                if(msg.ContainsKey("text")){try{Clipboard.SetText(Convert.ToString(msg["text"]));}catch{}}
                break;
            case "copy-report":
                try{Clipboard.SetText(BuildDiagnosticReport());}catch{}
                break;
            case "diag-send":
                RunDiagnostics("send",
                    msg.ContainsKey("note")?Convert.ToString(msg["note"]):"",
                    msg.ContainsKey("contact")?Convert.ToString(msg["contact"]):"");
                break;
            case "diag-copy":
                RunDiagnostics("copy",
                    msg.ContainsKey("note")?Convert.ToString(msg["note"]):"",
                    msg.ContainsKey("contact")?Convert.ToString(msg["contact"]):"");
                break;
            case "diag-save":
                RunDiagnostics("save",
                    msg.ContainsKey("note")?Convert.ToString(msg["note"]):"",
                    msg.ContainsKey("contact")?Convert.ToString(msg["contact"]):"");
                break;
            case "quit":
                quitting=true;Close();
                break;
        }
    }
    static string FormatPatchTargetsSummary(Dictionary<string,object> report){
        if(report==null || !report.ContainsKey("targets") || report["targets"]==null)return "";
        var list=report["targets"] as System.Collections.IEnumerable;
        if(list==null || list is string)return "";
        var items=new List<Dictionary<string,object>>();
        foreach(var item in list){
            var dict=item as Dictionary<string,object>;
            if(dict!=null)items.Add(dict);
        }
        if(items.Count==0)return "";
        var parts=new List<string>();
        foreach(var t in items){
            string name=t.ContainsKey("name")?Convert.ToString(t["name"]):"";
            string st=t.ContainsKey("state")?Convert.ToString(t["state"]):"";
            string ver=t.ContainsKey("version")?Convert.ToString(t["version"]):"";
            if(String.IsNullOrEmpty(name))continue;
            if(items.Count==1 && (st=="patched" || st=="unpatched")){
                parts.Add(String.IsNullOrEmpty(ver)?name:(name+" "+ver));
                continue;
            }
            string mark=st=="patched"?"✓":(st=="unpatched"?"— не пропатчен":(st=="unsupported"?"— не поддерживается":"— ошибка"));
            parts.Add(name+" "+mark);
        }
        return String.Join(" · ",parts);
    }
    void UpdatePatchUi(string state,string detail,string version,int rc,string action,string summary){
        patchStateCode=state;
        patchSummary=(state=="patched" || state=="partial" || state=="unpatched")?summary:"";
        string suffix=String.IsNullOrEmpty(version) || !String.IsNullOrEmpty(patchSummary)?"":" · Antigravity "+version;
        bool showError=(action=="patch" || action=="restore") && rc!=0 && (state=="patched" || state=="partial" || state=="unpatched");
        patchError.Text=showError?(String.IsNullOrEmpty(detail)?"Не удалось выполнить операцию":detail):"";
        patchError.Visible=showError;
        switch(state){
            case "patched":
                patchState.Text="Пропатчен"+suffix;patchState.ForeColor=Color.FromArgb(32,201,151);
                patchButton.Text="Восстановить";patchButton.Enabled=true;break;
            case "partial":
                patchState.Text="Пропатчен частично"+suffix;patchState.ForeColor=Color.FromArgb(255,169,77);
                patchButton.Text="Пропатчить";patchButton.Enabled=true;break;
            case "unpatched":
                patchState.Text="Не пропатчен"+suffix;patchState.ForeColor=muted;
                patchButton.Text="Пропатчить";patchButton.Enabled=true;break;
            case "missing":
                patchState.Text="Antigravity не найдена";patchState.ForeColor=muted;
                patchButton.Text="Пропатчить";patchButton.Enabled=false;break;
            case "unsupported":
                patchState.Text=String.IsNullOrEmpty(detail)?"Версия не поддерживается":detail;
                patchState.ForeColor=Color.FromArgb(255,169,77);patchButton.Text="Пропатчить";patchButton.Enabled=false;break;
            default:
                patchState.Text=String.IsNullOrEmpty(detail)?"Ошибка патчера":detail;
                patchState.ForeColor=Color.FromArgb(255,169,77);
                patchButton.Text="Повторить";patchButton.Enabled=true;break;
        }
        SyncWebUi(true);
    }
    async void RunAntigravity(string action){
        if(patchBusy)return;
        patchBusy=true;patchButton.Enabled=false;
        patchError.Visible=false;patchError.Text="";
        if(action=="status"){patchStateCode="checking";patchState.Text="Проверяем…";patchState.ForeColor=muted;}
        else{patchStateCode=action=="restore"?"restoring":"working";patchState.Text=action=="restore"?"Восстанавливаем…":"Патчим…";patchState.ForeColor=muted;}
        SyncWebUi(true);
        string output;
        try{
            var res=await Task.Run(()=>RunCoreCommand("antigravity-"+action,null,900000));
            output=res.Stdout;
        }catch(Exception ex){
            output=json.Serialize(new Dictionary<string,object>{{"state","error"},{"detail",ex.Message},{"rc",1}});
        }
        if(IsDisposed || Disposing)return;
        string state="error",detail="Не удалось разобрать ответ патчера",version="",summary="";
        int rc=1;
        try{
            var report=json.Deserialize<Dictionary<string,object>>(output);
            if(report!=null){
                state=report.ContainsKey("state")?Convert.ToString(report["state"]):"error";
                detail=report.ContainsKey("detail")?Convert.ToString(report["detail"]):"";
                version=report.ContainsKey("version")?Convert.ToString(report["version"]):"";
                rc=report.ContainsKey("rc")?Convert.ToInt32(report["rc"]):0;
                summary=FormatPatchTargetsSummary(report);
            }
        }catch{}
        patchBusy=false;
        UpdatePatchUi(state,detail,version,rc,action,summary);
    }
    TableLayoutPanel StoreMenuRow(Mark mark,Color tint,string title,string subtitle,Label countLabel,EventHandler click){
        var row=new TableLayoutPanel{AutoSize=true,Dock=DockStyle.Fill,ColumnCount=4,Margin=new Padding(0,4,0,4),Cursor=Cursors.Hand,BackColor=Color.Transparent};
        row.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        row.ColumnStyles.Add(new ColumnStyle(SizeType.Percent,100));
        row.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        row.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
        var icon=new Glyph(mark,tint);icon.Size=new Size(20,20);icon.Anchor=AnchorStyles.None;icon.Margin=new Padding(0,0,10,0);
        var textCol=new TableLayoutPanel{AutoSize=true,Dock=DockStyle.Fill,ColumnCount=1,Margin=Padding.Empty,BackColor=Color.Transparent};
        textCol.ColumnStyles.Add(new ColumnStyle(SizeType.Percent,100));
        var t=Copy(title,true);t.Margin=new Padding(0,1,4,0);t.Cursor=Cursors.Hand;
        var s=Copy(subtitle,false);s.Margin=new Padding(0,0,4,1);s.Cursor=Cursors.Hand;
        textCol.Controls.Add(t);textCol.Controls.Add(s);
        var chev=Copy("›",false);chev.Font=new Font("Segoe UI",11F);chev.Anchor=AnchorStyles.Right;chev.Margin=new Padding(2,1,0,2);chev.Cursor=Cursors.Hand;
        row.Click+=click;icon.Click+=click;textCol.Click+=click;t.Click+=click;s.Click+=click;chev.Click+=click;
        row.Controls.Add(icon,0,0);row.Controls.Add(textCol,1,0);
        if(countLabel!=null){countLabel.Click+=click;row.Controls.Add(countLabel,2,0);}
        row.Controls.Add(chev,3,0);
        return row;
    }
    void LoadStorePurchases(){
        storePurchases.Clear();
        try{
            if(File.Exists(savedPurchasesFile)){
                byte[] plain=ProtectedData.Unprotect(File.ReadAllBytes(savedPurchasesFile),null,DataProtectionScope.CurrentUser);
                var items=json.Deserialize<List<StorePurchaseItem>>(Encoding.UTF8.GetString(plain));
                if(items!=null){
                    for(int i=0;i<items.Count;i++){
                        if(items[i]!=null)storePurchases.Add(items[i]);
                    }
                }
            }
        }catch{}
        if(storePurchasesCount!=null)storePurchasesCount.Text=storePurchases.Count>0?storePurchases.Count.ToString():"";
    }
    static void WriteBytesAtomic(string path,byte[] data){
        string parent=Path.GetDirectoryName(path);
        if(!String.IsNullOrEmpty(parent))Directory.CreateDirectory(parent);
        string temp=Path.Combine(parent,Guid.NewGuid().ToString()+".tmp");
        try{
            File.WriteAllBytes(temp,data);
            if(File.Exists(path))File.Replace(temp,path,null);
            else File.Move(temp,path);
        }finally{
            if(File.Exists(temp)){try{File.Delete(temp);}catch{}}
        }
    }
    static bool IsSafeExternalUrl(string url){
        if(String.IsNullOrWhiteSpace(url))return false;
        Uri u;
        if(!Uri.TryCreate(url.Trim(),UriKind.Absolute,out u))return false;
        if(u.Scheme=="https")return true;
        if(u.Scheme=="http" && (u.Host=="127.0.0.1" || String.Equals(u.Host,"localhost",StringComparison.OrdinalIgnoreCase)))return true;
        return false;
    }
    static bool IsValidStoreId(string id){
        if(String.IsNullOrEmpty(id) || id.Length>128)return false;
        for(int i=0;i<id.Length;i++){
            char c=id[i];
            bool ok=(c>='a' && c<='z') || (c>='A' && c<='Z') || (c>='0' && c<='9') || c=='_' || c=='-';
            if(!ok)return false;
        }
        return true;
    }
    static void ClearControlsDisposing(Control.ControlCollection controls){
        if(controls==null || controls.Count==0)return;
        var items=new Control[controls.Count];
        controls.CopyTo(items,0);
        controls.Clear();
        foreach(var c in items){try{c.Dispose();}catch{}}
    }
    void SetSlotProxy(int slot,string scheme,string line){
        if(slot<0 || slot>=4)return;
        if(byField[slot].Checked)byField[slot].Checked=false;
        string normScheme=(scheme??"HTTP").ToUpperInvariant();
        if(normScheme=="SOCKS5H")normScheme="SOCKS5";
        if(Array.IndexOf(ProtocolPicker.Choices,normScheme)>=0)schemes[slot].Selected=normScheme;
        urls[slot].Text=line??"";
        pins[slot]=null;
        try{
            string raw=urls[slot].Text.Trim();
            if(raw.Length==0){addresses[slot].Clear();logins[slot].Clear();passwords[slot].Clear();}
            else{
                var ep=Endpoint(schemes[slot].Selected.ToLowerInvariant()+"://"+raw);
                addresses[slot].Text=(ep.Host.Contains(":")?"["+ep.Host.Trim('[',']')+"]":ep.Host)+":"+ep.Port;
                logins[slot].Text=ep.User;
                passwords[slot].Text=ep.Password;
            }
        }catch{addresses[slot].Clear();logins[slot].Clear();passwords[slot].Clear();}
    }
    void PersistStorePurchases(){
        try{
            byte[] data=ProtectedData.Protect(Encoding.UTF8.GetBytes(json.Serialize(storePurchases)),null,DataProtectionScope.CurrentUser);
            WriteBytesAtomic(savedPurchasesFile,data);
        }catch{}
        if(storePurchasesCount!=null)storePurchasesCount.Text=storePurchases.Count>0?storePurchases.Count.ToString():"";
    }
    void LoadStoreAuth(){
        storeAuth=null;
        try{
            if(File.Exists(savedStoreAuthFile)){
                byte[] plain=ProtectedData.Unprotect(File.ReadAllBytes(savedStoreAuthFile),null,DataProtectionScope.CurrentUser);
                var parsed=json.Deserialize<StoreVectraAuth>(Encoding.UTF8.GetString(plain));
                if(parsed!=null && !String.IsNullOrEmpty(parsed.Token))storeAuth=parsed;
            }
        }catch{}
    }
    void PersistStoreAuth(){
        try{
            if(storeAuth==null || String.IsNullOrEmpty(storeAuth.Token)){
                if(File.Exists(savedStoreAuthFile))File.Delete(savedStoreAuthFile);
                return;
            }
            byte[] data=ProtectedData.Protect(Encoding.UTF8.GetBytes(json.Serialize(storeAuth)),null,DataProtectionScope.CurrentUser);
            WriteBytesAtomic(savedStoreAuthFile,data);
        }catch{}
    }
    void PersistPendingOrder(){
        try{
            if(String.IsNullOrEmpty(storePendingOrderId)){
                if(File.Exists(pendingOrderFile))File.Delete(pendingOrderFile);
                return;
            }
            var rec=new PendingStoreOrder{OrderId=storePendingOrderId,PaymentUrl=storePendingPaymentUrl??""};
            WriteBytesAtomic(pendingOrderFile,Encoding.UTF8.GetBytes(json.Serialize(rec)));
        }catch{}
    }
    void LoadPendingOrder(){
        try{
            if(!File.Exists(pendingOrderFile))return;
            var rec=json.Deserialize<PendingStoreOrder>(File.ReadAllText(pendingOrderFile,Encoding.UTF8));
            if(rec==null || !IsValidStoreId(rec.OrderId)){
                try{File.Delete(pendingOrderFile);}catch{}
                return;
            }
            storePendingOrderId=rec.OrderId;
            storePendingPaymentUrl=IsSafeExternalUrl(rec.PaymentUrl)?rec.PaymentUrl:"";
            storeStatusMessage="Ждём подтверждения оплаты…";
            StartStorePolling(storePendingOrderId);
        }catch{}
    }
    void ClearPendingOrder(){
        if(storePollTimer!=null){storePollTimer.Stop();storePollTimer.Dispose();storePollTimer=null;}
        storePollInFlight=false;
        storePendingOrderId="";
        storePendingPaymentUrl="";
        PersistPendingOrder();
    }
    CoreCommandResult RunCoreCommand(string args,string stdinText,int timeoutMs,Dictionary<string,string> envOverrides=null){
        var psi=new ProcessStartInfo(Path.Combine(dir,"guard-core.exe"),args){
            UseShellExecute=false,CreateNoWindow=true,
            RedirectStandardInput=(stdinText!=null),
            RedirectStandardOutput=true,RedirectStandardError=true,
            StandardOutputEncoding=Encoding.UTF8,
            StandardErrorEncoding=Encoding.UTF8
        };
        if(envOverrides!=null){
            foreach(var kv in envOverrides){
                if(String.IsNullOrEmpty(kv.Value)){
                    if(psi.EnvironmentVariables.ContainsKey(kv.Key))psi.EnvironmentVariables.Remove(kv.Key);
                }else{
                    psi.EnvironmentVariables[kv.Key]=kv.Value;
                }
            }
        }
        using(var p=Process.Start(psi)){
            var stdoutTask=p.StandardOutput.ReadToEndAsync();
            var stderrTask=p.StandardError.ReadToEndAsync();
            if(stdinText!=null){
                using(var sw=new StreamWriter(p.StandardInput.BaseStream,new UTF8Encoding(false))){
                    sw.Write(stdinText);
                }
            }
            bool exited=p.WaitForExit(timeoutMs);
            if(!exited){
                try{p.Kill();}catch{}
                try{p.WaitForExit(2000);}catch{}
            }
            string stdoutText="";
            string stderrText="";
            try{if(stdoutTask.Wait(2000))stdoutText=stdoutTask.Result??"";}catch{}
            try{if(stderrTask.Wait(2000))stderrText=stderrTask.Result??"";}catch{}
            return new CoreCommandResult{
                Stdout=stdoutText,
                Stderr=stderrText,
                ExitCode=exited?p.ExitCode:-1,
                TimedOut=!exited
            };
        }
    }
    string RunGuardStoreCli(string arguments,string stdinBody=null,string tokenOverride=null,int timeoutMs=20000){
        string tok=tokenOverride ?? (storeAuth!=null?storeAuth.Token:"");
        var env=new Dictionary<string,string>{{"GUARD_STORE_TOKEN",tok??""}};
        return RunCoreCommand(arguments,stdinBody,timeoutMs,env).Stdout;
    }
    static StorePurchaseItem ParseStorePurchaseItem(Dictionary<string,object> it){
        Func<string,string> gs=k=>it.ContainsKey(k) && it[k]!=null?Convert.ToString(it[k]):"";
        bool renewable=it.ContainsKey("renewable") && it["renewable"]!=null && Convert.ToBoolean(it["renewable"]);
        bool reloadable=it.ContainsKey("reloadable") && it["reloadable"]!=null && Convert.ToBoolean(it["reloadable"]);
        int amtUsd=0;
        if(it.ContainsKey("amountUsd") && it["amountUsd"]!=null){
            try{amtUsd=Convert.ToInt32(it["amountUsd"]);}catch{}
        }
        return new StorePurchaseItem{
            Id=gs("id"),Kind=gs("kind"),Title=gs("title"),Country=gs("country"),
            ExpiresAt=gs("expiresAt"),ProxyLine=gs("proxyLine"),
            CardNumber=gs("cardNumber"),CardExp=gs("cardExp"),CardCvc=gs("cardCvc"),
            BillingAddress=gs("billingAddress"),AmountUsd=amtUsd,AccountEmail=gs("accountEmail"),
            AccountPass=gs("accountPass"),BindService=gs("bindService"),
            OrderId=gs("orderId"),Renewable=renewable,Reloadable=reloadable
        };
    }
    void UpsertStorePurchase(StorePurchaseItem item){
        if(item==null || String.IsNullOrEmpty(item.Id))return;
        string effOid=!String.IsNullOrEmpty(item.OrderId)?item.OrderId:(item.Id.StartsWith("ord_")?item.Id:"");
        int idx=storePurchases.FindIndex(x=>x!=null && (x.Id==item.Id || (!String.IsNullOrEmpty(effOid) && (x.OrderId==effOid || x.Id==effOid))));
        if(idx>=0)storePurchases[idx]=item;
        else storePurchases.Insert(0,item);
        PersistStorePurchases();
        SyncPurchasedProxiesToSaved();
    }
    void MergeCloudPurchases(List<StorePurchaseItem> remote){
        var cleanRemote=remote!=null?remote.Where(x=>x!=null).ToList():new List<StorePurchaseItem>();
        var merged=new List<StorePurchaseItem>(cleanRemote);
        var seenIds=new HashSet<string>(cleanRemote.Select(x=>x.Id??""));
        var seenOrders=new HashSet<string>(cleanRemote.Select(x=>!String.IsNullOrEmpty(x.OrderId)?x.OrderId:(x.Id!=null && x.Id.StartsWith("ord_")?x.Id:"")).Where(s=>!String.IsNullOrEmpty(s)));
        foreach(var local in storePurchases){
            if(local==null)continue;
            if(seenIds.Contains(local.Id??""))continue;
            string loid=!String.IsNullOrEmpty(local.OrderId)?local.OrderId:(local.Id!=null && local.Id.StartsWith("ord_")?local.Id:"");
            if(!String.IsNullOrEmpty(loid) && seenOrders.Contains(loid))continue;
            merged.Add(local);
        }
        storePurchases.Clear();
        storePurchases.AddRange(merged);
        PersistStorePurchases();
        SyncPurchasedProxiesToSaved();
    }
    async void StartVectraAuth(){
        if(storeAuthBusy)return;
        storeAuthBusy=true;storeStatusMessage="Открываем вход через Vectra ID…";SyncWebUi(true);
        string output="";
        try{output=await Task.Run(()=>RunGuardStoreCli("store-auth-start"));}catch{}
        if(IsDisposed || Disposing)return;
        try{
            var lines=output.Split(new[]{'\r','\n'},StringSplitOptions.RemoveEmptyEntries);
            var rep=lines.Length>0?json.Deserialize<Dictionary<string,object>>(lines[lines.Length-1]):null;
            int rc=rep!=null && rep.ContainsKey("rc")?Convert.ToInt32(rep["rc"]):1;
            string sid=rep!=null && rep.ContainsKey("sessionId")?Convert.ToString(rep["sessionId"]):"";
            string url=rep!=null && rep.ContainsKey("authUrl")?Convert.ToString(rep["authUrl"]):"";
            if(rc!=0 || !IsValidStoreId(sid) || !IsSafeExternalUrl(url)){
                storeAuthBusy=false;
                storeStatusMessage=rep!=null && rep.ContainsKey("detail")?Convert.ToString(rep["detail"]):"Не удалось начать вход через Vectra ID.";
                SyncWebUi(true);
                return;
            }
            try{Process.Start(new ProcessStartInfo(url){UseShellExecute=true});}catch{}
            storeStatusMessage="Подтвердите вход в браузере…";
            SyncWebUi(true);
            StartVectraAuthPolling(sid);
        }catch{
            storeAuthBusy=false;storeStatusMessage="Ошибка запуска входа через Vectra ID.";SyncWebUi(true);
        }
    }
    void StartVectraAuthPolling(string sessionId){
        if(!IsValidStoreId(sessionId)){storeAuthBusy=false;return;}
        if(storeAuthPollTimer!=null){storeAuthPollTimer.Stop();storeAuthPollTimer.Dispose();storeAuthPollTimer=null;}
        storeAuthPollInFlight=false;
        storeAuthPollAttempts=0;
        storeAuthPollTimer=new System.Windows.Forms.Timer{Interval=2500};
        storeAuthPollTimer.Tick+=async (s,e)=>{
            if(storeAuthPollInFlight)return;
            storeAuthPollAttempts++;
            if(storeAuthPollAttempts>120 || IsDisposed || Disposing){
                if(storeAuthPollTimer!=null){storeAuthPollTimer.Stop();storeAuthPollTimer.Dispose();storeAuthPollTimer=null;}
                storeAuthBusy=false;
                if(!IsDisposed && !Disposing){storeStatusMessage="Время входа через Vectra ID истекло.";SyncWebUi(true);}
                return;
            }
            storeAuthPollInFlight=true;
            try{
                string output=await Task.Run(()=>RunGuardStoreCli("store-auth-poll "+sessionId));
                if(IsDisposed || Disposing)return;
                var lines=output.Split(new[]{'\r','\n'},StringSplitOptions.RemoveEmptyEntries);
                if(lines.Length==0)return;
                var rep=json.Deserialize<Dictionary<string,object>>(lines[lines.Length-1]);
                if(rep==null)return;
                string st=rep.ContainsKey("state")?Convert.ToString(rep["state"]):"";
                if(st=="authenticated" && rep.ContainsKey("token")){
                    if(storeAuthPollTimer!=null){storeAuthPollTimer.Stop();storeAuthPollTimer.Dispose();storeAuthPollTimer=null;}
                    storeAuthBusy=false;
                    string tok=Convert.ToString(rep["token"]);
                    long uid=rep.ContainsKey("vectraUserId")?Convert.ToInt64(rep["vectraUserId"]):0;
                    string dname=rep.ContainsKey("displayName")?Convert.ToString(rep["displayName"]):("Vectra #"+uid);
                    storeAuth=new StoreVectraAuth{Token=tok,VectraUserId=uid,DisplayName=dname};
                    storeSyncGen++;
                    storeSyncing=false;
                    PersistStoreAuth();
                    storeStatusMessage="Вход выполнен: "+dname+". Синхронизируем покупки…";
                    SyncWebUi(true);
                    SyncVectraPurchases(false);
                }else if(st=="expired" || st=="error"){
                    if(storeAuthPollTimer!=null){storeAuthPollTimer.Stop();storeAuthPollTimer.Dispose();storeAuthPollTimer=null;}
                    storeAuthBusy=false;
                    storeStatusMessage=rep.ContainsKey("detail")?Convert.ToString(rep["detail"]):"Вход не завершён.";
                    SyncWebUi(true);
                }
            }catch{}
            finally{storeAuthPollInFlight=false;}
        };
        storeAuthPollTimer.Start();
    }
    async void SyncVectraPurchases(bool silent){
        if(storeAuth==null || String.IsNullOrEmpty(storeAuth.Token) || storeSyncing)return;
        int myGen=++storeSyncGen;
        storeSyncing=true;
        if(!silent){storeStatusMessage="Синхронизируем покупки с Vectra ID…";SyncWebUi(true);}
        string tok=storeAuth.Token;
        var localIds=storePurchases.Where(x=>x!=null).Select(x=>!String.IsNullOrEmpty(x.OrderId)?x.OrderId:(x.Id!=null && x.Id.StartsWith("ord_")?x.Id:"")).Where(s=>!String.IsNullOrEmpty(s)).Distinct().ToList();
        string output="";
        try{
            output=await Task.Run(()=>{
                if(localIds.Count>0){
                    string claimBody=json.Serialize(new Dictionary<string,object>{{"orderIds",localIds}});
                    try{RunGuardStoreCli("store-claim -",claimBody,tok,15000);}catch{}
                }
                return RunGuardStoreCli("store-purchases",null,tok,15000);
            });
        }catch{}
        if(IsDisposed || Disposing)return;
        if(myGen!=storeSyncGen || storeAuth==null || storeAuth.Token!=tok){
            if(myGen==storeSyncGen){storeSyncing=false;SyncWebUi(true);}
            return;
        }
        storeSyncing=false;
        try{
            var lines=output.Split(new[]{'\r','\n'},StringSplitOptions.RemoveEmptyEntries);
            var rep=lines.Length>0?json.Deserialize<Dictionary<string,object>>(lines[lines.Length-1]):null;
            if(rep==null){
                if(!silent){storeStatusMessage="Не удалось загрузить покупки.";SyncWebUi(true);}
                return;
            }
            if(rep.ContainsKey("unauthorized") && Convert.ToBoolean(rep["unauthorized"])){
                if(storeAuth!=null && storeAuth.Token==tok){
                    storeAuth=null;PersistStoreAuth();
                    if(!silent){storeStatusMessage="Сессия Vectra ID истекла — войдите снова.";}
                    SyncWebUi(true);
                }
                return;
            }
            int rc=rep.ContainsKey("rc")?Convert.ToInt32(rep["rc"]):1;
            if(rc==0){
                var remote=new List<StorePurchaseItem>();
                var arr=rep.ContainsKey("items")?rep["items"] as System.Collections.ArrayList:null;
                if(arr!=null){
                    foreach(var el in arr){
                        var d=el as Dictionary<string,object>;
                        if(d!=null)remote.Add(ParseStorePurchaseItem(d));
                    }
                }
                if(storeAuth!=null && storeAuth.Token==tok){
                    MergeCloudPurchases(remote);
                    if(!silent)storeStatusMessage=remote.Count==0?"Синхронизировано с Vectra ID.":"Восстановлено покупок: "+remote.Count+".";
                    SyncWebUi(true);
                }
            }else if(!silent){
                storeStatusMessage=rep.ContainsKey("detail")?Convert.ToString(rep["detail"]):"Ошибка синхронизации.";
                SyncWebUi(true);
            }
        }catch{
            if(!silent){storeStatusMessage="Ошибка синхронизации.";SyncWebUi(true);}
        }
    }
    void LogoutVectra(){
        string tok=storeAuth!=null?storeAuth.Token:"";
        storeSyncGen++;
        storeSyncing=false;
        storeAuth=null;PersistStoreAuth();
        storeStatusMessage="Вы вышли из Vectra ID. Локальные покупки сохранены.";
        SyncWebUi(true);
        if(!String.IsNullOrEmpty(tok)){
            Task.Run(()=>{try{RunGuardStoreCli("store-logout",null,tok,8000);}catch{}});
        }
    }
    async void SwitchStoreProxyProtocol(string orderId,string protocol){
        if(storeSwitchingProto || String.IsNullOrEmpty(orderId))return;
        storeSwitchingProto=true;
        storeStatusMessage="Переключаем протокол на "+protocol.ToUpperInvariant()+"…";
        SyncWebUi(true);
        string body=json.Serialize(new Dictionary<string,object>{{"orderId",orderId},{"protocol",protocol}});
        string output="";
        try{output=await Task.Run(()=>RunGuardStoreCli("store-switch-protocol -",body,null,30000));}catch{}
        if(IsDisposed || Disposing)return;
        storeSwitchingProto=false;
        try{
            var lines=output.Split(new[]{'\r','\n'},StringSplitOptions.RemoveEmptyEntries);
            var rep=lines.Length>0?json.Deserialize<Dictionary<string,object>>(lines[lines.Length-1]):null;
            int rc=rep!=null && rep.ContainsKey("rc")?Convert.ToInt32(rep["rc"]):1;
            if(rc==0 && rep.ContainsKey("item") && rep["item"] is Dictionary<string,object>){
                var updated=ParseStorePurchaseItem((Dictionary<string,object>)rep["item"]);
                string updOid=!String.IsNullOrEmpty(updated.OrderId)?updated.OrderId:(updated.Id!=null && updated.Id.StartsWith("ord_")?updated.Id:"");
                UndismissProxyTokens(ExtractHostPort(updated.ProxyLine),updOid,updated.Id);
                UpsertStorePurchase(updated);
                storeStatusMessage="Протокол переключён на "+protocol.ToUpperInvariant()+".";
                SyncWebUi(true);
                if(!String.IsNullOrEmpty(updated.ProxyLine)){
                    AddPurchasedProxy(updated.Country,updated.ProxyLine,updated.BindService);
                }
            }else{
                storeStatusMessage=rep!=null && rep.ContainsKey("detail") && !String.IsNullOrEmpty(Convert.ToString(rep["detail"]))
                    ?Convert.ToString(rep["detail"]):"Не удалось переключить протокол (лимит 1 раз в месяц).";
                SyncWebUi(true);
            }
        }catch{
            storeStatusMessage="Ошибка переключения протокола.";
            SyncWebUi(true);
        }
    }
    async void RefreshStoreCatalog(){
        try{
            string output=await Task.Run(()=>RunGuardStoreCli("store-catalog",null,null,15000));
            if(IsDisposed || Disposing)return;
            var lines=output.Split(new[]{'\r','\n'},StringSplitOptions.RemoveEmptyEntries);
            if(lines.Length==0)return;
            var rep=json.Deserialize<Dictionary<string,object>>(lines[lines.Length-1]);
            if(rep!=null && rep.ContainsKey("products")){
                var arr=rep["products"] as System.Collections.ArrayList;
                if(arr!=null && arr.Count>0){
                    var list=new List<Dictionary<string,object>>();
                    foreach(var el in arr){
                        var d=el as Dictionary<string,object>;
                        if(d!=null)list.Add(d);
                    }
                    if(list.Count>0){
                        storeCatalog=list;
                        SyncWebUi(true);
                    }
                }
            }
        }catch{}
    }
    async void CreateStoreOrder(Dictionary<string,object> payload){
        if(storeBusy || !String.IsNullOrEmpty(storePendingOrderId))return;
        storeBusy=true;storeStatusMessage="Создаём заказ…";SyncWebUi(true);
        string body=json.Serialize(payload);
        string output="";
        try{
            output=await Task.Run(()=>RunGuardStoreCli("store-order -",body,null,20000));
        }catch(Exception ex){
            output=json.Serialize(new Dictionary<string,object>{{"state","error"},{"detail",ex.Message},{"rc",1}});
        }
        if(IsDisposed || Disposing)return;
        storeBusy=false;
        try{
            var lines=output.Split(new[]{'\r','\n'},StringSplitOptions.RemoveEmptyEntries);
            var rep=lines.Length>0?json.Deserialize<Dictionary<string,object>>(lines[lines.Length-1]):null;
            int rc=rep!=null && rep.ContainsKey("rc")?Convert.ToInt32(rep["rc"]):1;
            string orderId=rep!=null && rep.ContainsKey("orderId")?Convert.ToString(rep["orderId"]):"";
            string payUrl=rep!=null && rep.ContainsKey("paymentUrl")?Convert.ToString(rep["paymentUrl"]):"";
            if(rc!=0 || String.IsNullOrEmpty(orderId) || String.IsNullOrEmpty(payUrl)){
                storeStatusMessage=rep!=null && rep.ContainsKey("detail") && !String.IsNullOrEmpty(Convert.ToString(rep["detail"]))
                    ?Convert.ToString(rep["detail"]):"Сервис оплаты скоро заработает.";
                SyncWebUi(true);
                return;
            }
            if(!IsValidStoreId(orderId) || !IsSafeExternalUrl(payUrl)){
                storeStatusMessage="Некорректная ссылка на оплату.";
                SyncWebUi(true);
                return;
            }
            try{Process.Start(new ProcessStartInfo(payUrl){UseShellExecute=true});}catch{}
            storePendingOrderId=orderId;
            storePendingPaymentUrl=payUrl;
            PersistPendingOrder();
            storeStatusMessage="Ждём подтверждения оплаты…";
            SyncWebUi(true);
            StartStorePolling(orderId);
        }catch{
            storeStatusMessage="Не удалось открыть оплату.";
            SyncWebUi(true);
        }
    }
    void StartStorePolling(string orderId){
        if(!IsValidStoreId(orderId)){ClearPendingOrder();return;}
        if(storePollTimer!=null){storePollTimer.Stop();storePollTimer.Dispose();storePollTimer=null;}
        storePollInFlight=false;
        storePollAttempts=0;
        storePollTimer=new System.Windows.Forms.Timer{Interval=3000};
        storePollTimer.Tick+=async (s,e)=>{
            if(storePollInFlight)return;
            storePollAttempts++;
            if(storePollAttempts>120 || IsDisposed || Disposing){
                ClearPendingOrder();
                if(!IsDisposed && !Disposing){storeStatusMessage="Время ожидания оплаты истекло.";SyncWebUi(true);}
                return;
            }
            storePollInFlight=true;
            string pollToken=storeAuth!=null?storeAuth.Token:"";
            try{
                string output=await Task.Run(()=>RunGuardStoreCli("store-poll "+orderId,null,pollToken,15000));
                if(IsDisposed || Disposing)return;
                if(storePendingOrderId!=orderId)return;
                var lines=output.Split(new[]{'\r','\n'},StringSplitOptions.RemoveEmptyEntries);
                if(lines.Length==0)return;
                var rep=json.Deserialize<Dictionary<string,object>>(lines[lines.Length-1]);
                if(rep==null)return;
                string st=rep.ContainsKey("state")?Convert.ToString(rep["state"]):"";
                if(st=="paid" && rep.ContainsKey("item") && rep["item"] is Dictionary<string,object>){
                    ClearPendingOrder();
                    var item=ParseStorePurchaseItem((Dictionary<string,object>)rep["item"]);
                    string paidOid=!String.IsNullOrEmpty(item.OrderId)?item.OrderId:(item.Id!=null && item.Id.StartsWith("ord_")?item.Id:"");
                    UndismissProxyTokens(ExtractHostPort(item.ProxyLine),paidOid,item.Id);
                    UpsertStorePurchase(item);
                    string effBind=item.BindService;
                    if(String.IsNullOrEmpty(effBind) && String.Equals(item.Kind,"claude_account",StringComparison.OrdinalIgnoreCase))
                        effBind="Claude";
                    bool pureProxy=String.Equals(item.Kind,"proxy",StringComparison.OrdinalIgnoreCase) && !String.IsNullOrEmpty(item.ProxyLine);
                    if(pureProxy){
                        storeStatusMessage="Готово! Прокси подключён.";
                        selectedService="";
                        pages.SelectedIndex=0;
                        SyncWebUi(true);
                        AddPurchasedProxy(item.Country,item.ProxyLine,effBind,true);
                    }else{
                        storeStatusMessage=String.Equals(item.Kind,"vectra_card",StringComparison.OrdinalIgnoreCase) && !String.IsNullOrEmpty(paidOid) && storeCardStates.ContainsKey(paidOid)
                            ?"Готово! Карта обновлена."
                            :"Готово! Сохранено в «Мои покупки».";
                        currentStoreDetail="purchases";
                        pages.SelectedIndex=5;
                        SyncWebUi(true);
                        if(String.Equals(item.Kind,"vectra_card",StringComparison.OrdinalIgnoreCase) && !String.IsNullOrEmpty(paidOid)){
                            RefreshStoreCardState(paidOid);
                        }
                        if(!String.IsNullOrEmpty(item.ProxyLine)){
                            AddPurchasedProxy(item.Country,item.ProxyLine,effBind,false);
                        }
                    }
                }else if(st=="expired" || st=="error"){
                    ClearPendingOrder();
                    storeStatusMessage=rep.ContainsKey("detail")?Convert.ToString(rep["detail"]):"Заказ не оплачен.";
                    SyncWebUi(true);
                }else if(rep.ContainsKey("detail") && !String.IsNullOrEmpty(Convert.ToString(rep["detail"]))){
                    storeStatusMessage=Convert.ToString(rep["detail"]);
                    SyncWebUi(true);
                }
            }catch{}
            finally{storePollInFlight=false;}
        };
        storePollTimer.Start();
    }
    async void RefreshStoreCardState(string orderId){
        string oid=(orderId??"").Trim();
        if(!IsValidStoreId(oid) || cardRefreshInFlight.Contains(oid))return;
        cardRefreshInFlight.Add(oid);
        string tok=storeAuth!=null?storeAuth.Token:"";
        string output="";
        try{
            output=await Task.Run(()=>RunGuardStoreCli("store-card-state "+oid,null,tok,10000));
        }catch{}
        finally{cardRefreshInFlight.Remove(oid);}
        if(IsDisposed || Disposing)return;
        try{
            var lines=output.Split(new[]{'\r','\n'},StringSplitOptions.RemoveEmptyEntries);
            var rep=lines.Length>0?json.Deserialize<Dictionary<string,object>>(lines[lines.Length-1]):null;
            int rc=rep!=null && rep.ContainsKey("rc")?Convert.ToInt32(rep["rc"]):1;
            if(rc==0 && rep!=null){
                storeCardStates[oid]=rep;
                SyncWebUi(true);
            }
        }catch{}
    }
    async void RedeemDigisellerCode(string rawCode){
        if(storeRedeeming)return;
        string raw=rawCode??"";
        var sb=new System.Text.StringBuilder(raw.Length);
        bool badChar=false;
        for(int i=0;i<raw.Length;i++){
            char c=raw[i];
            if(c==' ' || c=='\t' || c=='\r' || c=='\n' || c=='-' || c=='_')continue;
            if((c>='a' && c<='z') || (c>='A' && c<='Z') || (c>='0' && c<='9')){sb.Append(c);}
            else{badChar=true;break;}
        }
        string code=sb.ToString();
        if(badChar || code.Length!=16){
            storeStatusMessage="Код Digiseller должен состоять из 16 латинских букв и цифр.";
            SyncWebUi(true);
            return;
        }
        storeRedeeming=true;storeStatusMessage="Проверяем код покупки Plati / Digiseller…";SyncWebUi(true);
        string tok=storeAuth!=null?storeAuth.Token:"";
        string output="";
        try{
            output=await Task.Run(()=>RunGuardStoreCli("store-redeem "+code,null,tok,35000));
        }catch{}
        if(IsDisposed || Disposing)return;
        storeRedeeming=false;
        try{
            var lines=output.Split(new[]{'\r','\n'},StringSplitOptions.RemoveEmptyEntries);
            var rep=lines.Length>0?json.Deserialize<Dictionary<string,object>>(lines[lines.Length-1]):null;
            int rc=rep!=null && rep.ContainsKey("rc")?Convert.ToInt32(rep["rc"]):1;
            if(rc==0 && rep!=null && rep.ContainsKey("item") && rep["item"] is Dictionary<string,object>){
                var item=ParseStorePurchaseItem((Dictionary<string,object>)rep["item"]);
                string paidOid=!String.IsNullOrEmpty(item.OrderId)?item.OrderId:(item.Id!=null && item.Id.StartsWith("ord_")?item.Id:"");
                UndismissProxyTokens(ExtractHostPort(item.ProxyLine),paidOid,item.Id);
                UpsertStorePurchase(item);
                storeStatusMessage="Прокси по коду активирован!";
                currentStoreDetail="purchases";
                pages.SelectedIndex=5;
                SyncWebUi(true);
                if(!String.IsNullOrEmpty(item.ProxyLine)){
                    AddPurchasedProxy(item.Country,item.ProxyLine,item.BindService??"",false);
                }
            }else{
                storeStatusMessage=rep!=null && rep.ContainsKey("detail") && !String.IsNullOrEmpty(Convert.ToString(rep["detail"]))
                    ?Convert.ToString(rep["detail"]):"Не удалось проверить код покупки.";
                SyncWebUi(true);
            }
        }catch{
            storeStatusMessage="Ошибка активации кода покупки.";
            SyncWebUi(true);
        }
    }
    void OpenStoreDetail(string kind){
        currentStoreDetail=kind;
        storeDetailHost.SuspendLayout();
        ClearControlsDisposing(storeDetailHost.Controls);
        var backToStore=ActionButton("←  Магазин",(s,e)=>pages.SelectedIndex=4);
        backToStore.Margin=new Padding(0,0,0,8);
        storeDetailHost.Controls.Add(backToStore);
        if(kind=="proxy"){
            var h=Copy("Чистый прокси",true);h.Font=new Font("Segoe UI Semibold",15F);storeDetailHost.Controls.Add(h);
            storeDetailHost.Controls.Add(Copy("Выделенный IP, проверенный для Claude, ChatGPT и Antigravity.",false));
            var c=Card();
            c.Controls.Add(Copy("Страна",false));
            var picker=new CountryPicker(new[]{"Нидерланды","Германия","США","Финляндия","Великобритания","Сингапур","Япония"}){Dock=DockStyle.Fill,Margin=new Padding(0,4,0,8)};
            c.Controls.Add(picker);
            c.Controls.Add(Copy("Срок",false));
            var termRow=new TableLayoutPanel{AutoSize=true,Dock=DockStyle.Fill,ColumnCount=2,Margin=new Padding(0,4,0,10)};
            termRow.ColumnStyles.Add(new ColumnStyle(SizeType.Percent,50));termRow.ColumnStyles.Add(new ColumnStyle(SizeType.Percent,50));
            var m1=ActionButton("1 месяц",(s,e)=>{});m1.Dock=DockStyle.Fill;m1.BackColor=Color.FromArgb(48,54,61);
            var m3=ActionButton("3 месяца",(s,e)=>{});m3.Dock=DockStyle.Fill;m3.Margin=new Padding(6,0,0,0);
            m1.Click+=(s,e)=>{m1.BackColor=Color.FromArgb(48,54,61);m3.BackColor=btnFill;m1.Invalidate();m3.Invalidate();};
            m3.Click+=(s,e)=>{m3.BackColor=Color.FromArgb(48,54,61);m1.BackColor=btnFill;m1.Invalidate();m3.Invalidate();};
            termRow.Controls.Add(m1,0,0);termRow.Controls.Add(m3,1,0);
            c.Controls.Add(termRow);
            var pay=ActionButton("Оплатить · Скоро",(s,e)=>{});pay.Dock=DockStyle.Fill;pay.Enabled=false;pay.MinimumSize=new Size(0,34);
            c.Controls.Add(pay);
            c.Controls.Add(Copy("После оплаты прокси сам добавится в Guard и подключится.",false));
            storeDetailHost.Controls.Add(c);
        }else if(kind=="card"){
            var h=Copy("Карта Vectra Pay",true);h.Font=new Font("Segoe UI Semibold",15F);storeDetailHost.Controls.Add(h);
            storeDetailHost.Controls.Add(Copy("Предоплаченная Visa с готовым Billing Address под оплату ИИ.",false));
            var c=Card();
            c.Controls.Add(Copy("Номинал",false));
            var amtRow=new TableLayoutPanel{AutoSize=true,Dock=DockStyle.Fill,ColumnCount=3,Margin=new Padding(0,4,0,10)};
            amtRow.ColumnStyles.Add(new ColumnStyle(SizeType.Percent,33.3f));amtRow.ColumnStyles.Add(new ColumnStyle(SizeType.Percent,33.3f));amtRow.ColumnStyles.Add(new ColumnStyle(SizeType.Percent,33.4f));
            var a20=ActionButton("$20",(s,e)=>{});a20.Dock=DockStyle.Fill;a20.BackColor=Color.FromArgb(48,54,61);
            var a100=ActionButton("$100",(s,e)=>{});a100.Dock=DockStyle.Fill;a100.Margin=new Padding(6,0,0,0);
            var a200=ActionButton("$200",(s,e)=>{});a200.Dock=DockStyle.Fill;a200.Margin=new Padding(6,0,0,0);
            Action<Button> pickAmt=sel=>{foreach(var b in new[]{a20,a100,a200}){b.BackColor=b==sel?Color.FromArgb(48,54,61):btnFill;b.Invalidate();}};
            a20.Click+=(s,e)=>pickAmt(a20);a100.Click+=(s,e)=>pickAmt(a100);a200.Click+=(s,e)=>pickAmt(a200);
            amtRow.Controls.Add(a20,0,0);amtRow.Controls.Add(a100,1,0);amtRow.Controls.Add(a200,2,0);
            c.Controls.Add(amtRow);
            var pay=ActionButton("Выпустить карту · Скоро",(s,e)=>{});pay.Dock=DockStyle.Fill;pay.Enabled=false;pay.MinimumSize=new Size(0,34);
            c.Controls.Add(pay);
            c.Controls.Add(Copy("Карта появится в «Мои покупки» с копированием в 1 клик.",false));
            storeDetailHost.Controls.Add(c);
        }else if(kind=="claude"){
            var h=Copy("Аккаунт Claude",true);h.Font=new Font("Segoe UI Semibold",15F);storeDetailHost.Controls.Add(h);
            storeDetailHost.Controls.Add(Copy("Верифицированный аккаунт с доступом к почте.",false));
            var c=Card();
            var withIp=new DarkCheckBox{Text="Добавить личный IP (привяжется к Claude автоматически)",Checked=true,Dock=DockStyle.Fill,Margin=new Padding(0,4,0,10)};
            c.Controls.Add(withIp);
            var pay=ActionButton("Оплатить · Скоро",(s,e)=>{});pay.Dock=DockStyle.Fill;pay.Enabled=false;pay.MinimumSize=new Size(0,34);
            c.Controls.Add(pay);
            c.Controls.Add(Copy("Логин, пароль и почта сохранятся в «Мои покупки».",false));
            storeDetailHost.Controls.Add(c);
        }else{
            var h=Copy("Мои покупки",true);h.Font=new Font("Segoe UI Semibold",15F);storeDetailHost.Controls.Add(h);
            if(storePurchases.Count==0){
                var empty=Card();
                empty.Controls.Add(Copy("Покупок пока нет",true));
                empty.Controls.Add(Copy("Купленные прокси, карты Vectra Pay и аккаунты появятся здесь и сохранятся зашифрованно.",false));
                storeDetailHost.Controls.Add(empty);
            }else{
                foreach(var entry in storePurchases){
                    if(entry==null)continue;
                    var item=entry;
                    var c=Card();
                    c.Controls.Add(Copy(item.Title??"Покупка",true));
                    if(!String.IsNullOrEmpty(item.CardNumber)){
                        var copyNum=ActionButton("Копировать номер карты",(s,e)=>{try{Clipboard.SetText(item.CardNumber);}catch{}});
                        c.Controls.Add(copyNum);
                    }
                    if(!String.IsNullOrEmpty(item.ProxyLine)){
                        var copyProxy=ActionButton("Копировать прокси",(s,e)=>{try{Clipboard.SetText(item.ProxyLine);}catch{}});
                        c.Controls.Add(copyProxy);
                    }
                    storeDetailHost.Controls.Add(c);
                }
            }
        }
        storeDetailHost.ResumeLayout(true);
        pages.SelectedIndex=5;
    }
    void LoadSavedProxies(){
        savedProxies.Clear();
        try{
            if(!File.Exists(savedLibrary))return;
            byte[] plain=ProtectedData.Unprotect(File.ReadAllBytes(savedLibrary),null,DataProtectionScope.CurrentUser);
            var items=json.Deserialize<List<SavedProxyItem>>(Encoding.UTF8.GetString(plain));
            if(items!=null){
                for(int i=0;i<items.Count;i++){
                    if(items[i]!=null)savedProxies.Add(items[i]);
                }
            }
        }catch{}
        RenderSavedProxies();
    }
    void PersistSavedProxies(){
        try{
            byte[] data=ProtectedData.Protect(Encoding.UTF8.GetBytes(json.Serialize(savedProxies)),null,DataProtectionScope.CurrentUser);
            WriteBytesAtomic(savedLibrary,data);
        }catch{}
    }
    void LoadDismissedStoreProxies(){
        dismissedStoreProxies.Clear();
        try{
            if(!File.Exists(dismissedStoreProxiesFile))return;
            var lines=File.ReadAllLines(dismissedStoreProxiesFile,Encoding.UTF8);
            for(int i=0;i<lines.Length;i++){
                string ln=(lines[i]??"").Trim();
                if(ln.Length>0)dismissedStoreProxies.Add(ln);
            }
        }catch{}
    }
    void PersistDismissedStoreProxies(){
        try{
            var sorted=dismissedStoreProxies.OrderBy(x=>x,StringComparer.OrdinalIgnoreCase).ToArray();
            string content=String.Join("\n",sorted)+(sorted.Length>0?"\n":"");
            WriteBytesAtomic(dismissedStoreProxiesFile,new UTF8Encoding(false).GetBytes(content));
        }catch{}
    }
    static List<string> DismissTokensForSaved(SavedProxyItem item){
        var tokens=new List<string>();
        if(item==null)return tokens;
        if(!String.IsNullOrEmpty(item.OrderId))tokens.Add("oid:"+item.OrderId.Trim());
        if(!String.IsNullOrEmpty(item.Id) && item.Id.StartsWith("store_",StringComparison.Ordinal)){
            string rawId=item.Id.Substring("store_".Length).Trim();
            if(rawId.Length>0)tokens.Add("pid:"+rawId);
        }
        string hp=ExtractHostPort(item.Line);
        if(!String.IsNullOrEmpty(hp))tokens.Add("hp:"+hp);
        return tokens;
    }
    static List<string> DismissTokensForPurchase(StorePurchaseItem pr,string hp,string effOid){
        var tokens=new List<string>();
        if(pr==null)return tokens;
        if(!String.IsNullOrEmpty(effOid))tokens.Add("oid:"+effOid.Trim());
        if(!String.IsNullOrEmpty(pr.Id))tokens.Add("pid:"+pr.Id.Trim());
        if(!String.IsNullOrEmpty(hp))tokens.Add("hp:"+hp.Trim().ToLowerInvariant());
        return tokens;
    }
    bool IsPurchaseDismissed(StorePurchaseItem pr,string hp,string effOid){
        var tokens=DismissTokensForPurchase(pr,hp,effOid);
        for(int i=0;i<tokens.Count;i++){
            if(dismissedStoreProxies.Contains(tokens[i]))return true;
        }
        return false;
    }
    void DismissSavedProxy(SavedProxyItem item){
        if(item==null)return;
        bool isStore=item.FromStore || !String.IsNullOrEmpty(item.OrderId) || (!String.IsNullOrEmpty(item.Id) && item.Id.StartsWith("store_",StringComparison.Ordinal));
        if(!isStore){
            string hp=ExtractHostPort(item.Line);
            if(!String.IsNullOrEmpty(hp)){
                for(int i=0;i<storePurchases.Count;i++){
                    var pr=storePurchases[i];
                    if(pr!=null && !String.IsNullOrWhiteSpace(pr.ProxyLine) && String.Equals(ExtractHostPort(pr.ProxyLine),hp,StringComparison.OrdinalIgnoreCase)){
                        isStore=true;
                        break;
                    }
                }
            }
        }
        if(!isStore)return;
        var tokens=DismissTokensForSaved(item);
        bool added=false;
        for(int i=0;i<tokens.Count;i++){
            if(dismissedStoreProxies.Add(tokens[i]))added=true;
        }
        if(added)PersistDismissedStoreProxies();
    }
    void UndismissProxyTokens(string hp,string orderId,string purchaseId){
        bool removed=false;
        if(!String.IsNullOrEmpty(hp) && dismissedStoreProxies.Remove("hp:"+hp.Trim().ToLowerInvariant()))removed=true;
        if(!String.IsNullOrEmpty(orderId) && dismissedStoreProxies.Remove("oid:"+orderId.Trim()))removed=true;
        if(!String.IsNullOrEmpty(purchaseId) && dismissedStoreProxies.Remove("pid:"+purchaseId.Trim()))removed=true;
        if(removed)PersistDismissedStoreProxies();
    }
    static string NormalizeScheme(string scheme){
        string s=(scheme??"HTTP").Trim().ToUpperInvariant();
        if(s=="SOCKS5H")s="SOCKS5";
        if(s!="HTTP" && s!="HTTPS" && s!="SOCKS5")s="HTTP";
        return s;
    }
    static string FormatHostPort(ProxyEndpoint ep){
        if(ep==null)return "";
        string hostPart=ep.Host.Contains(":")?"["+ep.Host.Trim('[',']')+"]":ep.Host;
        return hostPart+":"+ep.Port;
    }
    static string FormatProxyLine(ProxyEndpoint ep){
        if(ep==null)return "";
        string hp=FormatHostPort(ep);
        if(String.IsNullOrEmpty(ep.User) && String.IsNullOrEmpty(ep.Password))return hp;
        return Uri.EscapeDataString(ep.User??"")+":"+Uri.EscapeDataString(ep.Password??"")+"@"+hp;
    }
    static bool IsValidPortStr(string s){
        int port;
        return int.TryParse(s,out port) && port>=1 && port<=65535;
    }
    static bool LooksLikeHostPort(string s){
        string t=(s??"").Trim().TrimEnd('/');
        if(t.Length==0)return false;
        if(t.StartsWith("[",StringComparison.Ordinal)){
            int close=t.IndexOf(']');
            return close>1 && close+2<t.Length && t[close+1]==':' && IsValidPortStr(t.Substring(close+2));
        }
        int colon=t.LastIndexOf(':');
        if(colon<=0 || t.IndexOf(':')!=colon)return false;
        string host=t.Substring(0,colon);
        return host.IndexOfAny(new[]{'@','/','?','#','\\',' '})<0 && IsValidPortStr(t.Substring(colon+1));
    }
    static string ExtractHostPort(string line){
        string raw=(line??"").Trim();
        if(raw.Length==0)return "";
        var ep=TryParseEndpoint("HTTP",raw);
        if(ep!=null)return FormatHostPort(ep).ToLowerInvariant();
        int schemeIdx=raw.IndexOf("://",StringComparison.Ordinal);
        if(schemeIdx>=0)raw=raw.Substring(schemeIdx+3);
        raw=raw.TrimEnd('/');
        int at=raw.LastIndexOf('@');
        if(at>=0 && at+1<raw.Length){
            string afterAt=raw.Substring(at+1).Trim().TrimEnd('/');
            if(LooksLikeHostPort(afterAt))return afterAt.ToLowerInvariant();
        }
        if(!raw.StartsWith("[",StringComparison.Ordinal)){
            string[] parts=raw.Split(new[]{':'},4);
            if(parts.Length>=2 && parts[0].IndexOf('@')<0 && IsValidPortStr(parts[1])){
                if(parts.Length==2 || parts.Length==4)
                    return (parts[0]+":"+parts[1]).ToLowerInvariant();
            }
        }
        if(at>=0 && at+1<raw.Length)return raw.Substring(at+1).Trim().TrimEnd('/').ToLowerInvariant();
        return raw.ToLowerInvariant();
    }
    static ProxyEndpoint TryParseEndpoint(string scheme,string line){
        try{
            string raw=(line??"").Trim();
            if(raw.Length==0)return null;
            if(raw.StartsWith("socks5h://",StringComparison.OrdinalIgnoreCase))
                raw="socks5://"+raw.Substring("socks5h://".Length);
            else if(raw.IndexOf("://",StringComparison.Ordinal)<0)
                raw=NormalizeScheme(scheme).ToLowerInvariant()+"://"+raw;
            return Endpoint(raw);
        }catch{return null;}
    }
    int ServiceSlotIndex(string service){
        if(String.IsNullOrWhiteSpace(service))return -1;
        for(int i=1;i<names.Length;i++){
            if(String.Equals(names[i],service.Trim(),StringComparison.OrdinalIgnoreCase))return i;
        }
        return -1;
    }
    SavedProxyItem FindSavedByHostPort(string hostPort){
        if(String.IsNullOrEmpty(hostPort))return null;
        return savedProxies.FirstOrDefault(p=>p!=null && String.Equals(ExtractHostPort(p.Line),hostPort,StringComparison.OrdinalIgnoreCase));
    }
    static string PrecheckEndpointKey(string scheme,string line){
        string hp=ExtractHostPort(line);
        if(String.IsNullOrEmpty(hp))return "";
        return NormalizeScheme(scheme).ToLowerInvariant()+"|"+hp;
    }
    static string PrecheckKeyForSaved(SavedProxyItem item){
        if(item==null)return "";
        string epKey=PrecheckEndpointKey(item.Scheme,item.Line);
        if(!String.IsNullOrEmpty(epKey))return epKey;
        return !String.IsNullOrEmpty(item.Id)?"id:"+item.Id:"";
    }
    void SaveProxyToLibrary(string scheme,string line,string country){
        if(String.IsNullOrWhiteSpace(line))return;
        string normScheme=NormalizeScheme(scheme);
        string normLine=line.Trim();
        var ep=TryParseEndpoint(normScheme,normLine);
        if(ep!=null){
            normScheme=NormalizeScheme(ep.Scheme);
            normLine=FormatProxyLine(ep);
        }
        string hp=ExtractHostPort(normLine);
        UndismissProxyTokens(hp,"","");
        SavedProxyItem existing=null;
        if(!String.IsNullOrEmpty(hp)){
            existing=savedProxies.FirstOrDefault(p=>p!=null && String.Equals(ExtractHostPort(p.Line),hp,StringComparison.OrdinalIgnoreCase));
        }
        if(existing==null){
            existing=savedProxies.FirstOrDefault(p=>p!=null && String.Equals(p.Scheme,normScheme,StringComparison.OrdinalIgnoreCase) && p.Line==normLine);
        }
        if(existing!=null){
            existing.Scheme=normScheme;
            existing.Line=normLine;
            if(!String.IsNullOrEmpty(country))existing.Country=country;
        }else{
            savedProxies.Add(new SavedProxyItem{Id=Guid.NewGuid().ToString("N"),Country=country??"",Scheme=normScheme,Line=normLine});
        }
        PersistSavedProxies();
        RenderSavedProxies();
    }
    void SyncPurchasedProxiesToSaved(){
        bool changed=false;
        for(int i=0;i<storePurchases.Count;i++){
            var pr=storePurchases[i];
            if(pr==null || String.IsNullOrWhiteSpace(pr.ProxyLine))continue;
            var ep=TryParseEndpoint("SOCKS5",pr.ProxyLine);
            if(ep==null)continue;
            string normScheme=NormalizeScheme(ep.Scheme);
            string normLine=FormatProxyLine(ep);
            string hp=FormatHostPort(ep).ToLowerInvariant();
            string effOid=!String.IsNullOrEmpty(pr.OrderId)?pr.OrderId:(pr.Id!=null && pr.Id.StartsWith("ord_")?pr.Id:"");
            if(IsPurchaseDismissed(pr,hp,effOid))continue;
            SavedProxyItem existing=null;
            if(!String.IsNullOrEmpty(hp)){
                existing=savedProxies.FirstOrDefault(p=>p!=null && String.Equals(ExtractHostPort(p.Line),hp,StringComparison.OrdinalIgnoreCase));
            }
            if(existing==null && !String.IsNullOrEmpty(effOid)){
                existing=savedProxies.FirstOrDefault(p=>p!=null && !String.IsNullOrEmpty(p.OrderId) && p.OrderId==effOid);
            }
            if(existing!=null){
                if(!String.Equals(existing.Scheme,normScheme,StringComparison.OrdinalIgnoreCase)){existing.Scheme=normScheme;changed=true;}
                if(existing.Line!=normLine){existing.Line=normLine;changed=true;}
                if(!String.IsNullOrEmpty(pr.Country) && existing.Country!=pr.Country){existing.Country=pr.Country;changed=true;}
                if(!existing.FromStore){existing.FromStore=true;changed=true;}
                if(!String.IsNullOrEmpty(pr.ExpiresAt) && existing.ExpiresAt!=pr.ExpiresAt){existing.ExpiresAt=pr.ExpiresAt;changed=true;}
                if(!String.IsNullOrEmpty(effOid) && existing.OrderId!=effOid){existing.OrderId=effOid;changed=true;}
            }else{
                string newId=!String.IsNullOrEmpty(pr.Id)?"store_"+pr.Id:Guid.NewGuid().ToString("N");
                if(savedProxies.Any(p=>p!=null && p.Id==newId))newId=Guid.NewGuid().ToString("N");
                savedProxies.Add(new SavedProxyItem{
                    Id=newId,
                    Country=pr.Country??"",
                    Scheme=normScheme,
                    Line=normLine,
                    FromStore=true,
                    ExpiresAt=pr.ExpiresAt??"",
                    OrderId=effOid
                });
                changed=true;
            }
        }
        if(changed){
            PersistSavedProxies();
            RenderSavedProxies();
        }
    }
    void AssignServiceProxy(string service,string savedId,string rawScheme,string rawProxyLine,string country){
        int slot=ServiceSlotIndex(service);
        if(slot<1 || slot>3 || checkingProxy)return;
        string targetScheme="";
        string targetLine="";
        if(!String.IsNullOrEmpty(savedId)){
            var item=savedProxies.FirstOrDefault(p=>p!=null && p.Id==savedId);
            if(item==null)return;
            targetScheme=NormalizeScheme(item.Scheme);
            targetLine=(item.Line??"").Trim();
        }else if(!String.IsNullOrWhiteSpace(rawProxyLine)){
            string fallbackScheme=String.IsNullOrWhiteSpace(rawScheme)?"SOCKS5":rawScheme;
            var ep=TryParseEndpoint(fallbackScheme,rawProxyLine);
            if(ep==null){
                svcAssignSeq++;
                svcAssignOk=false;
                inputFeedback.Text="Проверьте строку прокси. Пример: логин:пароль@адрес:порт.";
                inputFeedback.Visible=true;
                SyncWebUi(true);
                return;
            }
            targetScheme=NormalizeScheme(ep.Scheme);
            targetLine=FormatProxyLine(ep);
            SaveProxyToLibrary(targetScheme,targetLine,country??"");
        }else{
            return;
        }
        if(String.IsNullOrWhiteSpace(targetLine))return;
        bool wasActive=relay!=null || retrying;
        bool commonEmpty=String.IsNullOrWhiteSpace(urls[0].Text);
        ProxySlotsSnapshot prevSnap=wasActive?CaptureSlotsSnapshot():null;
        if(wasActive){
            Stop();
            retrying=false;
        }
        SetSlotProxy(slot,targetScheme,targetLine);
        pins[slot]="";
        proxyPrechecks.Remove("slot:"+slot);
        ShowRouteOptions(true);
        svcAssignSeq++;
        svcAssignOk=true;
        if(commonEmpty){
            inputFeedback.Text="Прокси назначен для "+names[slot]+". Укажите общий прокси, чтобы включить Guard.";
            inputFeedback.Visible=true;
            SyncWebUi(true);
            return;
        }
        inputFeedback.Text="";
        inputFeedback.Visible=false;
        SyncWebUi(true);
        ConnectWithFallbackAsync(prevSnap,wasActive);
    }
    void AssignServiceCommon(string service){
        int slot=ServiceSlotIndex(service);
        if(slot<1 || slot>3 || checkingProxy)return;
        if(String.IsNullOrWhiteSpace(urls[slot].Text)){
            SyncWebUi(true);
            return;
        }
        bool wasActive=relay!=null || retrying;
        ProxySlotsSnapshot prevSnap=wasActive?CaptureSlotsSnapshot():null;
        if(wasActive){
            Stop();
            retrying=false;
        }
        SetSlotProxy(slot,"HTTP","");
        pins[slot]="";
        proxyPrechecks.Remove("slot:"+slot);
        SyncWebUi(true);
        if(wasActive && !String.IsNullOrWhiteSpace(urls[0].Text)){
            ConnectWithFallbackAsync(prevSnap,wasActive);
        }
    }
    static object GetDictVal(Dictionary<string,object> d,params string[] keys){
        if(d==null || keys==null)return null;
        for(int i=0;i<keys.Length;i++){
            string k=keys[i];
            if(d.ContainsKey(k))return d[k];
            foreach(var kv in d){
                if(String.Equals(kv.Key,k,StringComparison.OrdinalIgnoreCase))return kv.Value;
            }
        }
        return null;
    }
    static string GetDictStr(Dictionary<string,object> d,params string[] keys){
        object v=GetDictVal(d,keys);
        return v==null?"":Convert.ToString(v);
    }
    static Dictionary<string,object> NormalizeServicePrecheck(object rawVal){
        bool ok=false;
        string st="bad";
        string ip="";
        string country="";
        string reason="";
        if(rawVal is bool){
            ok=(bool)rawVal;
            st=ok?"ok":"bad";
        }else if(rawVal is string){
            string low=Convert.ToString(rawVal).Trim().ToLowerInvariant();
            if(low=="ok" || low=="pass" || low=="green" || low=="open" || low=="available" || low=="true"){ok=true;st="ok";}
            else if(low=="warn" || low=="warning" || low=="partial" || low=="mismatch" || low=="changed" || low=="inconsistent"){ok=false;st="warn";}
            else{ok=false;st="bad";}
        }else if(rawVal is Dictionary<string,object>){
            var sd=(Dictionary<string,object>)rawVal;
            string rawSt=GetDictStr(sd,"status","state","tone").Trim().ToLowerInvariant();
            ip=GetDictStr(sd,"ip","exitIp","exit_ip");
            country=GetDictStr(sd,"country","traceCountry","trace_country");
            reason=GetDictStr(sd,"reason","detail","error","message");
            object okVal=GetDictVal(sd,"ok","available","allowed","pass");
            if(okVal is bool){
                ok=(bool)okVal;
                st=ok?"ok":(rawSt=="warn" || rawSt=="warning" || rawSt=="partial" || rawSt=="mismatch" || rawSt=="changed" || rawSt=="inconsistent"?"warn":"bad");
            }else if(rawSt=="ok" || rawSt=="pass" || rawSt=="green" || rawSt=="open" || rawSt=="available"){
                ok=true;st="ok";
            }else if(rawSt=="warn" || rawSt=="warning" || rawSt=="partial" || rawSt=="mismatch" || rawSt=="changed" || rawSt=="inconsistent"){
                ok=false;st="warn";
            }else{
                ok=false;st="bad";
            }
        }
        return new Dictionary<string,object>{
            {"ok",ok},
            {"status",st},
            {"ip",ip},
            {"country",country},
            {"reason",reason}
        };
    }
    static Dictionary<string,object> BuildPrecheckError(string detail,long elapsedMs){
        return new Dictionary<string,object>{
            {"status","error"},
            {"ip",""},
            {"country",""},
            {"detail",detail??"Не удалось проверить прокси."},
            {"services",new Dictionary<string,object>()},
            {"elapsedMs",elapsedMs},
            {"checkedAt",DateTimeOffset.UtcNow.ToUnixTimeSeconds()}
        };
    }
    Dictionary<string,object> ParsePrecheckOutput(CoreCommandResult res,long elapsedMs){
        if(res==null)return BuildPrecheckError("Не удалось запустить проверку прокси.",elapsedMs);
        string stdout=(res.Stdout??"").Trim();
        string stderr=(res.Stderr??"").Trim();
        Dictionary<string,object> parsed=null;
        if(!String.IsNullOrEmpty(stdout)){
            var lines=stdout.Split(new[]{'\r','\n'},StringSplitOptions.RemoveEmptyEntries);
            for(int i=lines.Length-1;i>=0;i--){
                string ln=lines[i].Trim();
                if(!ln.StartsWith("{",StringComparison.Ordinal))continue;
                try{
                    parsed=json.Deserialize<Dictionary<string,object>>(ln);
                    if(parsed!=null)break;
                }catch{}
            }
        }
        if(parsed==null){
            if(res.TimedOut){
                string msg="Прокси не ответил за 12 с.";
                if(HasActiveVpn())msg+=" Возможно, мешает VPN.";
                return BuildPrecheckError(msg,elapsedMs);
            }
            string rawErr=!String.IsNullOrEmpty(stdout)?stdout:stderr;
            if(rawErr.Length>180)rawErr=rawErr.Substring(0,180);
            if(String.IsNullOrWhiteSpace(rawErr))rawErr="Не удалось проверить прокси.";
            return BuildPrecheckError(rawErr,elapsedMs);
        }
        string ip=GetDictStr(parsed,"ip","exitIp","exit_ip");
        string country=GetDictStr(parsed,"country","exitCountry","exit_country");
        string detail=GetDictStr(parsed,"detail","error","reason","message");
        long finalElapsed=elapsedMs;
        object rawMs=GetDictVal(parsed,"elapsedMs","elapsed_ms","latencyMs","durationMs");
        if(rawMs!=null){
            try{
                long m=Convert.ToInt64(rawMs);
                if(m>0)finalElapsed=m;
            }catch{}
        }
        var svcMap=new Dictionary<string,object>();
        var rawServices=GetDictVal(parsed,"services") as Dictionary<string,object>;
        int okCount=0;
        int svcCount=0;
        if(rawServices!=null){
            var targetNames=new[]{"Claude","ChatGPT","Antigravity"};
            for(int i=0;i<targetNames.Length;i++){
                string sn=targetNames[i];
                object sv=GetDictVal(rawServices,sn);
                if(sv==null)continue;
                var normSvc=NormalizeServicePrecheck(sv);
                svcMap[sn]=normSvc;
                svcCount++;
                if((bool)normSvc["ok"])okCount++;
                if(String.IsNullOrEmpty(ip)){
                    string sip=Convert.ToString(normSvc["ip"]??"");
                    if(!String.IsNullOrEmpty(sip))ip=sip;
                }
                if(String.IsNullOrEmpty(country)){
                    string sc=Convert.ToString(normSvc["country"]??"");
                    if(!String.IsNullOrEmpty(sc))country=sc;
                }
                if(String.IsNullOrEmpty(detail)){
                    string sr=Convert.ToString(normSvc["reason"]??"");
                    if(!String.IsNullOrEmpty(sr))detail=sr;
                }
            }
        }
        string rawSt=GetDictStr(parsed,"status","state").Trim().ToLowerInvariant();
        string normStatus;
        if(rawSt=="ok" || rawSt=="pass" || rawSt=="green" || rawSt=="open")normStatus="ok";
        else if(rawSt=="partial" || rawSt=="warn" || rawSt=="warning")normStatus="warn";
        else if(rawSt=="error" || rawSt=="timeout" || rawSt=="unreachable" || rawSt=="auth_failed" || rawSt=="invalid")normStatus="error";
        else if(rawSt=="bad" || rawSt=="fail" || rawSt=="failed" || rawSt=="blocked" || rawSt=="closed" || rawSt=="red")normStatus="bad";
        else if(svcCount>0)normStatus=okCount==svcCount?"ok":(okCount>0?"warn":"bad");
        else normStatus=!String.IsNullOrEmpty(ip)?"ok":"error";
        if(normStatus=="error" && String.IsNullOrEmpty(detail)){
            detail=res.TimedOut?"Прокси не ответил за 12 с.":"Прокси не отвечает.";
        }
        return new Dictionary<string,object>{
            {"status",normStatus},
            {"ip",ip},
            {"country",country},
            {"detail",detail},
            {"services",svcMap},
            {"elapsedMs",finalElapsed},
            {"checkedAt",DateTimeOffset.UtcNow.ToUnixTimeSeconds()}
        };
    }
    async void RunProxyPrecheckAsync(string savedId,int slotIdx,string rawScheme,string rawLine,string customKey){
        var keys=new List<string>();
        if(!String.IsNullOrEmpty(customKey))keys.Add(customKey);
        if(!String.IsNullOrEmpty(savedId)){
            string idKey="id:"+savedId;
            if(!keys.Contains(idKey))keys.Add(idKey);
            var item=savedProxies.FirstOrDefault(p=>p!=null && p.Id==savedId);
            if(item==null)return;
            rawScheme=item.Scheme;
            rawLine=item.Line;
        }else if(slotIdx>=0 && slotIdx<4){
            string slotKey="slot:"+slotIdx;
            if(!keys.Contains(slotKey))keys.Add(slotKey);
            if(String.IsNullOrWhiteSpace(rawScheme))rawScheme=schemes[slotIdx].Selected;
            if(String.IsNullOrWhiteSpace(rawLine))rawLine=urls[slotIdx].Text;
            if(byField[slotIdx].Checked && !ValidFields(slotIdx)){
                var err=BuildPrecheckError("Проверьте адрес и порт прокси.",0);
                for(int k=0;k<keys.Count;k++)proxyPrechecks[keys[k]]=err;
                SyncWebUi(true);
                return;
            }
        }
        string fallbackScheme=String.IsNullOrWhiteSpace(rawScheme)?"SOCKS5":rawScheme;
        var ep=TryParseEndpoint(fallbackScheme,rawLine);
        if(ep==null){
            var err=BuildPrecheckError("Проверьте строку прокси. Пример: логин:пароль@адрес:порт.",0);
            if(keys.Count==0)keys.Add("raw:"+(rawLine??"").Trim());
            for(int k=0;k<keys.Count;k++)proxyPrechecks[keys[k]]=err;
            SyncWebUi(true);
            return;
        }
        string epKey=PrecheckEndpointKey(ep.Scheme,FormatProxyLine(ep));
        if(!String.IsNullOrEmpty(epKey) && !keys.Contains(epKey))keys.Add(epKey);
        for(int k=0;k<keys.Count;k++){
            if(precheckBusyKeys.Contains(keys[k]))return;
        }
        for(int k=0;k<keys.Count;k++)precheckBusyKeys.Add(keys[k]);
        SyncWebUi(true);
        bool entered=false;
        Dictionary<string,object> result=null;
        var sw=Stopwatch.StartNew();
        try{
            await precheckGate.WaitAsync();
            entered=true;
            if(IsDisposed || Disposing)return;
            var req=new Dictionary<string,object>{
                {"Scheme",ep.Scheme},
                {"Host",ep.Host},
                {"Port",ep.Port},
                {"User",ep.User??""},
                {"Password",ep.Password??""},
                {"AllowGoogleCountryMismatch",allowMismatch.Checked}
            };
            string body=json.Serialize(req)+"\n";
            var res=await Task.Run(()=>RunCoreCommand("proxy-precheck",body,12000));
            sw.Stop();
            if(IsDisposed || Disposing)return;
            result=ParsePrecheckOutput(res,sw.ElapsedMilliseconds);
        }catch(Exception ex){
            sw.Stop();
            result=BuildPrecheckError(ex.Message,sw.ElapsedMilliseconds);
        }finally{
            if(entered){try{precheckGate.Release();}catch{}}
            for(int k=0;k<keys.Count;k++)precheckBusyKeys.Remove(keys[k]);
            if(!IsDisposed && !Disposing){
                if(result!=null){
                    for(int k=0;k<keys.Count;k++)proxyPrechecks[keys[k]]=result;
                }
                SyncWebUi(true);
            }
        }
    }
    void RunPrecheckAll(){
        var ids=savedProxies.Where(p=>p!=null && !String.IsNullOrEmpty(p.Id)).Select(p=>p.Id).ToList();
        for(int i=0;i<ids.Count;i++){
            RunProxyPrecheckAsync(ids[i],-1,"","","");
        }
        string u0=(urls[0].Text??"").Trim();
        if(!String.IsNullOrEmpty(u0)){
            string hp0=ExtractHostPort(u0);
            if(FindSavedByHostPort(hp0)==null){
                RunProxyPrecheckAsync("",0,schemes[0].Selected,u0,"");
            }
        }
    }
    public void AddPurchasedProxy(string country,string connectionLine,string bindService="",bool returnHome=false){
        if(checkingProxy)return;
        try{
            string rawLine=(connectionLine??"").Trim();
            if(String.IsNullOrEmpty(rawLine))return;
            if(rawLine.StartsWith("socks5h://",StringComparison.OrdinalIgnoreCase))
                rawLine="socks5://"+rawLine.Substring("socks5h://".Length);
            else if(rawLine.IndexOf("://",StringComparison.Ordinal)<0)
                rawLine="socks5://"+rawLine;
            var ep=Endpoint(rawLine);
            string hostPart=ep.Host.Contains(":")?"["+ep.Host.Trim('[',']')+"]":ep.Host;
            string line=ep.User=="" && ep.Password==""?hostPart+":"+ep.Port:Uri.EscapeDataString(ep.User)+":"+Uri.EscapeDataString(ep.Password)+"@"+hostPart+":"+ep.Port;
            SaveProxyToLibrary(ep.Scheme.ToUpperInvariant(),line,country);
            int slot=0;
            if(!String.IsNullOrEmpty(bindService) && !String.IsNullOrWhiteSpace(urls[0].Text)){
                for(int i=1;i<names.Length;i++){
                    if(String.Equals(names[i],bindService,StringComparison.OrdinalIgnoreCase)){slot=i;break;}
                }
            }
            bool wasActive=relay!=null || retrying;
            ProxySlotsSnapshot prevSnap=wasActive?CaptureSlotsSnapshot():null;
            if(wasActive){Stop();retrying=false;}
            SetSlotProxy(slot,ep.Scheme.ToUpperInvariant(),line);
            pins[slot]="";
            proxyPrechecks.Remove("slot:"+slot);
            if(slot>0)ShowRouteOptions(true);
            if(returnHome){selectedService="";pages.SelectedIndex=0;}
            SyncWebUi(true);
            ConnectWithFallbackAsync(prevSnap,wasActive);
        }catch{}
    }
    static string SavedProxyTitle(SavedProxyItem item){
        string host=item.Line??"";
        int at=host.LastIndexOf('@');
        if(at>=0 && at+1<host.Length)host=host.Substring(at+1);
        return String.IsNullOrEmpty(item.Country)?host:item.Country+" · "+host;
    }
    void RenderSavedProxies(){
        if(savedProxiesList==null)return;
        savedProxiesList.SuspendLayout();
        ClearControlsDisposing(savedProxiesList.Controls);
        foreach(var entry in savedProxies){
            if(entry==null)continue;
            var item=entry;
            var row=new TableLayoutPanel{AutoSize=true,Dock=DockStyle.Fill,ColumnCount=4,Margin=new Padding(0,2,0,2)};
            row.ColumnStyles.Add(new ColumnStyle(SizeType.Percent,100));
            row.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            row.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            row.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            var title=Copy(SavedProxyTitle(item),false);title.ForeColor=ink;title.Margin=new Padding(2,6,4,2);
            var use=ActionButton("Выбрать",(s,e)=>{
                if(checkingProxy)return;
                if(relay!=null)Disconnect();
                retrying=false;
                SetSlotProxy(0,item.Scheme,item.Line);
                SyncWebUi(true);
            });
            var copy=ActionButton("Копировать",(s,e)=>{
                try{
                    Clipboard.SetText(item.Scheme.ToLowerInvariant()+"://"+item.Line);
                    var btn=(Button)s;btn.Text="Скопировано";
                    var t=new Timer{Interval=1500};t.Tick+=(ts,te)=>{t.Stop();t.Dispose();if(!btn.IsDisposed)btn.Text="Копировать";};t.Start();
                }catch{}
            });
            var del=ActionButton("×",(s,e)=>{DismissSavedProxy(item);savedProxies.RemoveAll(p=>p==null || p.Id==item.Id);PersistSavedProxies();RenderSavedProxies();SyncWebUi(true);});
            row.Controls.Add(title,0,0);row.Controls.Add(use,1,0);row.Controls.Add(copy,2,0);row.Controls.Add(del,3,0);
            savedProxiesList.Controls.Add(row);
        }
        savedProxiesList.ResumeLayout(true);
        savedProxiesCard.Visible=savedProxies.Count>0;
    }
    async void RunAppUpdate(string action){
        if(updateBusy)return;
        updateBusy=true;updateButton.Enabled=false;updateBannerButton.Enabled=false;
        updateState.Text=action=="install"?"Скачиваем обновление…":"Проверяем обновления…";
        updateState.ForeColor=muted;
        SyncWebUi(true);
        string output;
        try{
            var res=await Task.Run(()=>RunCoreCommand("app-update-"+action+" "+Application.ProductVersion,null,300000));
            output=res.Stdout;
        }catch(Exception ex){
            output=json.Serialize(new Dictionary<string,object>{{"state","error"},{"detail",ex.Message}});
        }
        if(IsDisposed || Disposing)return;
        string state="error",latest="",detail="Не удалось проверить обновления";
        try{
            var report=json.Deserialize<Dictionary<string,object>>(output);
            if(report!=null){
                state=report.ContainsKey("state")?Convert.ToString(report["state"]):"error";
                latest=report.ContainsKey("latest")?Convert.ToString(report["latest"]):"";
                detail=report.ContainsKey("detail")?Convert.ToString(report["detail"]):"";
            }
        }catch{}
        updateBusy=false;
        if(state=="available" && !String.IsNullOrEmpty(latest)){
            availableVersion=latest;
            updateState.Text="Доступна версия "+latest;updateState.ForeColor=Color.FromArgb(102,217,232);
            updateButton.Text="Обновить";updateButton.BackColor=accent;updateButton.Enabled=true;
            updateBannerText.Text="Доступно обновление "+latest;updateBanner.Visible=true;updateBannerButton.Enabled=true;
        }else if(state=="installing"){
            updateState.Text=String.IsNullOrEmpty(detail)?"Устанавливаем обновление…":detail;
            updateState.ForeColor=Color.FromArgb(32,201,151);
            SyncWebUi(true);
            quitting=true;Close();
            return;
        }else if(state=="current"){
            availableVersion="";
            updateState.Text="Установлена последняя версия ("+Application.ProductVersion+")";updateState.ForeColor=muted;
            updateButton.Text="Проверить";updateButton.BackColor=btnFill;updateButton.Enabled=true;
            updateBanner.Visible=false;
        }else{
            availableVersion="";
            updateState.Text=String.IsNullOrEmpty(detail)?"Не удалось проверить обновления":detail;
            updateState.ForeColor=Color.FromArgb(255,107,107);
            updateButton.Text="Проверить";updateButton.BackColor=btnFill;updateButton.Enabled=true;
            updateBanner.Visible=false;updateBannerButton.Enabled=true;
        }
        SyncWebUi(true);
    }
    void ShowRouteOptions(bool show){
        optionalRoutes.Visible=show;routeOptions.Text=show?"Отдельные прокси  ▾":"Отдельные прокси  ▸";
        pages.SelectedTab.PerformLayout();
    }
    void UpdateModeHint(){
        modeHint.Text=ProxyOnly?"Guard только предупреждает о риске.":"При опасном IP Guard блокирует запросы к ИИ через прокси.";
    }
    void PersistProtectionPreference(){
        if(loadingSaved || smokeMode)return;
        try{
            string dirPath=Path.GetDirectoryName(saved);
            if(!String.IsNullOrEmpty(dirPath))Directory.CreateDirectory(dirPath);
            File.WriteAllText(protectionPrefFile,ProxyOnly?"0":"1");
            if(File.Exists(saved)){
                byte[] bytes=ProtectedData.Unprotect(File.ReadAllBytes(saved),null,DataProtectionScope.CurrentUser);
                var r=json.Deserialize<Route[]>(Encoding.UTF8.GetString(bytes));
                if(r!=null && r.Length==4 && r[0].ProxyOnly!=ProxyOnly){
                    r[0].ProxyOnly=ProxyOnly;
                    byte[] data=ProtectedData.Protect(Encoding.UTF8.GetBytes(json.Serialize(r)),null,DataProtectionScope.CurrentUser);
                    string temp=Path.Combine(dirPath,Guid.NewGuid().ToString()+".tmp");
                    try{File.WriteAllBytes(temp,data);File.Replace(temp,saved,null);}
                    finally{if(File.Exists(temp))File.Delete(temp);}
                }
            }
        }catch{}
    }
    void ShowReason(int i,string reason){
        reason=reason??"";
        reasons[i].Text=reason;reasons[i].Visible=reason.Length>0;
        outcomes[i].AccessibleDescription=reason;detail.SetToolTip(outcomes[i],reason);
    }
    void ShowWindow(){Show();WindowState=FormWindowState.Normal;Activate();}
    void State(string text,bool open){
        if(checkingProxy && (pages.SelectedIndex==1 || !String.IsNullOrEmpty(selectedService)) && relay==null){inputFeedback.Text=text;inputFeedback.Visible=true;}
        long nowUnix=(long)(DateTime.UtcNow-new DateTime(1970,1,1,0,0,0,DateTimeKind.Utc)).TotalSeconds;
        string health=ComputeProxyHealth(nowUnix);
        string liveBadge=health=="authError"?"Ошибка входа":health=="unreachable"?"Нет ответа":health=="degraded"?"Сбой связи":"Подключён";
        status.Text=text;status.AccessibleDescription=text;proxyBadge.Text=relay==null?"Выключен":relayReady?liveBadge:"Подключаем…";
        verdict.Text=open?"Можно работать":relay==null?"Прокси отключён":leases==null?"Проверяем подключение":"Доступ ограничен";
        bool closed=relay!=null && leases!=null && text.StartsWith("Доступно сервисов: 0 из 3",StringComparison.Ordinal);
        if(closed)verdict.Text="Доступ закрыт";
        verdict.ForeColor=open?Color.FromArgb(32,201,151):closed?Color.FromArgb(255,107,107):Color.FromArgb(255,169,77);
        summary.BackColor=relay==null?card:open?Color.FromArgb(17,39,34):closed?Color.FromArgb(44,21,25):Color.FromArgb(43,32,18);
        summary.BorderColor=relay==null?cardBorder:open?Color.FromArgb(25,112,86):closed?Color.FromArgb(130,42,46):Color.FromArgb(136,88,24);
        if(relay==null)verdict.ForeColor=ink;
        bool routing=ProxyOnly && relayReady;
        if(routing){
            verdict.Text=health=="authError"?"Ошибка входа в прокси":health=="unreachable"?"Прокси не отвечает":health=="degraded"?"Сбой связи с прокси":health=="reputationOnly"?"Прокси работает":"Только прокси";
            verdict.ForeColor=(health=="authError")?Color.FromArgb(255,107,107):(health=="unreachable" || health=="degraded")?Color.FromArgb(255,169,77):ink;
            summary.BackColor=leases==null?card:open?Color.FromArgb(17,39,34):Color.FromArgb(43,32,18);
            summary.BorderColor=leases==null?cardBorder:open?Color.FromArgb(25,112,86):Color.FromArgb(136,88,24);
        }
        bool danger=leases!=null && leases.Values.Any(r=>r.HighRisk && r.Until==0);
        if(routing && danger){verdict.Text="Высокий риск";verdict.ForeColor=Color.FromArgb(255,107,107);summary.BackColor=Color.FromArgb(44,21,25);summary.BorderColor=Color.FromArgb(130,42,46);}
        if(retrying && relay==null){verdict.Text="Восстанавливаем соединение";proxyBadge.Text="Переподключение";verdict.ForeColor=Color.FromArgb(255,169,77);}
        if(verdictGlyph!=null){
            verdictGlyph.CurrentMark=relay==null?Mark.Shield:(open && !(routing && danger))?Mark.CheckCircle:Mark.Warn;
            verdictGlyph.ForeColor=verdict.ForeColor;
            verdictGlyph.Invalidate();
        }
        if(!relayReady)checkAddress.Enabled=false;
        else if(checkAddress.Text!="Проверяем…")checkAddress.Enabled=true;
        start.BackColor=relay!=null || retrying?ControlPaint.Light(card,.17f):accent;
        tray.Text="Guard · "+verdict.Text;
        string mood=relay==null?"off":(routing && danger) || closed?"danger":routing && open?"proxy":routing?"warn":open?"ok":"warn";
        SetTrayMood(mood);
        SyncWebUi(false);
    }
    sealed class ProxyEndpoint {
        public string Scheme,Host,User,Password;
        public int Port;
    }
    sealed class ProxySlotsSnapshot {
        public string[] Urls;
        public string[] Schemes;
        public string[] Pins;
        public bool[] ByField;
    }
    ProxySlotsSnapshot CaptureSlotsSnapshot(){
        var snap=new ProxySlotsSnapshot{
            Urls=new string[4],
            Schemes=new string[4],
            Pins=new string[4],
            ByField=new bool[4]
        };
        for(int i=0;i<4;i++){
            snap.Urls[i]=urls[i].Text??"";
            snap.Schemes[i]=schemes[i].Selected;
            snap.Pins[i]=pins[i];
            snap.ByField[i]=byField[i].Checked;
        }
        return snap;
    }
    void RestoreSlotsSnapshot(ProxySlotsSnapshot snap){
        if(snap==null)return;
        for(int i=0;i<4;i++){
            SetSlotProxy(i,snap.Schemes[i],snap.Urls[i]);
            pins[i]=snap.Pins[i];
            if(snap.ByField[i])byField[i].Checked=true;
            proxyPrechecks.Remove("slot:"+i);
        }
    }
    static ProxyEndpoint Endpoint(string text) {
        if(text!=null && text.StartsWith("socks5h://",StringComparison.OrdinalIgnoreCase))
            text="socks5://"+text.Substring("socks5h://".Length);
        Uri u;
        int split=text.IndexOf("://",StringComparison.Ordinal);
        if(split<1)throw new FormatException();
        string body=text.Substring(split+3);
        if(body.Contains("://"))throw new FormatException();
        if(!body.StartsWith("[",StringComparison.Ordinal)){
            int at=body.LastIndexOf('@');
            bool afterAtIsHostPort=at>=0 && at+1<body.Length && LooksLikeHostPort(body.Substring(at+1));
            if(!afterAtIsHostPort){
                var parts=body.Split(new[]{':'},4);
                if(parts.Length==4 && parts[0].IndexOf('@')<0 && parts[2].IndexOf('@')<0 && IsValidPortStr(parts[1]))
                    text=text.Substring(0,split+3)+Uri.EscapeDataString(parts[2])+":"+Uri.EscapeDataString(parts[3])+"@"+parts[0]+":"+parts[1];
            }
        }
        if(!Uri.TryCreate(text,UriKind.Absolute,out u) || (u.Scheme!="http" && u.Scheme!="https" && u.Scheme!="socks5") || u.Port<1 || u.AbsolutePath.Trim('/').Length>0 || u.Query!="" || u.Fragment!="") throw new FormatException();
        string[] auth=u.UserInfo.Split(new[]{':'},2);
        return new ProxyEndpoint {Scheme=u.Scheme, Host=u.DnsSafeHost, Port=u.Port, User=Uri.UnescapeDataString(auth[0]),Password=auth.Length>1?Uri.UnescapeDataString(auth[1]):""};
    }
    async Task<string> MeasureExit(object endpoint,int index){
        var request=json.Deserialize<Dictionary<string,object>>(json.Serialize(endpoint));
        if(index>0)request["CheckService"]=names[index];
        string body=json.Serialize(request)+"\n";
        var res=await Task.Run(()=>RunCoreCommand("proxy-check",body,30000));
        string value=(res.Stdout??"").Trim();
        System.Net.IPAddress ip;
        if(res.TimedOut || res.ExitCode!=0 || !System.Net.IPAddress.TryParse(value,out ip))throw new IOException();
        return ip.ToString();
    }
    async void Connect(){
        await ConnectAsync();
    }
    async void ConnectWithFallbackAsync(ProxySlotsSnapshot prevSnap,bool restoreOnFailure){
        bool ok=await ConnectAsync();
        if(ok || IsDisposed || Disposing)return;
        if(restoreOnFailure && prevSnap!=null && relay==null && !String.IsNullOrWhiteSpace(prevSnap.Urls[0])){
            string failMsg=inputFeedback.Visible && !String.IsNullOrEmpty(inputFeedback.Text)
                ? inputFeedback.Text
                : status.Text;
            RestoreSlotsSnapshot(prevSnap);
            SyncWebUi(true);
            bool restored=await ConnectAsync(true);
            if(IsDisposed || Disposing)return;
            if(restored){
                string notice="Не удалось подключить выбранный прокси — возвращён прежний.";
                if(!String.IsNullOrEmpty(failMsg) && !failMsg.StartsWith("Откройте настройки",StringComparison.Ordinal)){
                    notice=failMsg.TrimEnd('.')+". Возвращён прежний прокси.";
                }
                inputFeedback.Text=notice;
                inputFeedback.Visible=true;
                SyncWebUi(true);
            }else if(!String.IsNullOrEmpty(failMsg)){
                inputFeedback.Text=failMsg;
                inputFeedback.Visible=true;
                SyncWebUi(true);
            }
        }
    }
    string FreshVerifiedPrecheckIp(ProxyEndpoint ep,int slotIndex){
        if(ep==null)return "";
        string epKey=PrecheckEndpointKey(ep.Scheme,FormatProxyLine(ep));
        if(String.IsNullOrEmpty(epKey) || !proxyPrechecks.ContainsKey(epKey))return "";
        var pre=proxyPrechecks[epKey] as Dictionary<string,object>;
        if(pre==null)return "";
        long checkedAt=0;
        try{if(pre.ContainsKey("checkedAt") && pre["checkedAt"]!=null)checkedAt=Convert.ToInt64(pre["checkedAt"]);}catch{return "";}
        long age=DateTimeOffset.UtcNow.ToUnixTimeSeconds()-checkedAt;
        if(age<0 || age>60)return "";
        var svcs=pre.ContainsKey("services")?pre["services"] as Dictionary<string,object>:null;
        if(svcs==null)return "";
        if(slotIndex>0 && slotIndex<names.Length){
            string sn=names[slotIndex];
            if(!svcs.ContainsKey(sn))return "";
            var sd=svcs[sn] as Dictionary<string,object>;
            if(sd==null || !sd.ContainsKey("ok") || !(sd["ok"] is bool) || !(bool)sd["ok"])return "";
            string sip=sd.ContainsKey("ip") && sd["ip"]!=null?Convert.ToString(sd["ip"]):"";
            System.Net.IPAddress parsedIp;
            return !String.IsNullOrEmpty(sip) && System.Net.IPAddress.TryParse(sip,out parsedIp)?parsedIp.ToString():"";
        }
        string st=pre.ContainsKey("status") && pre["status"]!=null?Convert.ToString(pre["status"]):"";
        if(st!="ok")return "";
        string topIp=pre.ContainsKey("ip") && pre["ip"]!=null?Convert.ToString(pre["ip"]):"";
        System.Net.IPAddress topParsed;
        if(String.IsNullOrEmpty(topIp) || !System.Net.IPAddress.TryParse(topIp,out topParsed))return "";
        string canonicalIp=topParsed.ToString();
        var reqNames=new[]{"Claude","ChatGPT","Antigravity"};
        for(int k=0;k<reqNames.Length;k++){
            if(!svcs.ContainsKey(reqNames[k]))return "";
            var sd=svcs[reqNames[k]] as Dictionary<string,object>;
            if(sd==null || !sd.ContainsKey("ok") || !(sd["ok"] is bool) || !(bool)sd["ok"])return "";
            string sip=sd.ContainsKey("ip") && sd["ip"]!=null?Convert.ToString(sd["ip"]):"";
            System.Net.IPAddress sp;
            if(String.IsNullOrEmpty(sip) || !System.Net.IPAddress.TryParse(sip,out sp) || sp.ToString()!=canonicalIp)return "";
        }
        return canonicalIp;
    }
    async Task<bool> ConnectAsync(bool keepCurrentPage=false) {
        if(checkingProxy || relay!=null)return false;
        checkingProxy=true;inputFeedback.Visible=false;Inputs(false);start.Enabled=false;
        try {
            var profiles=new Dictionary<string,object>();var routes=new List<Route>();
            var endpoints=new ProxyEndpoint[4];
            var measureSlots=new List<int>();
            for(int i=0;i<4;i++) {
                if(byField[i].Checked && !ValidFields(i)){State("Проверьте адрес и порт прокси. Если указан пароль, заполните логин.",false);return false;}
                string url=urls[i].Text.Trim(), ip=pins[i] ?? "";
                var route=new Route{Address=url==""?"":schemes[i].Selected.ToLowerInvariant()+"://"+url,IP=ip,ProxyOnly=i==0 && ProxyOnly,AllowGoogleCountryMismatch=i==0 && allowMismatch.Checked};
                routes.Add(route);
                if(url=="" && ip=="" && i>0)continue;
                System.Net.IPAddress parsed;
                if(url=="" || (ip!="" && (!System.Net.IPAddress.TryParse(ip,out parsed) || parsed.ToString()!=ip)))throw new FormatException();
                var endpoint=Endpoint(route.Address);
                endpoints[i]=endpoint;
                if(ip==""){
                    if(i>0 && String.Equals(route.Address,routes[0].Address,StringComparison.Ordinal)){
                        // Will inherit routes[0].IP once slot 0 resolves.
                        continue;
                    }
                    string fastIp=FreshVerifiedPrecheckIp(endpoint,i);
                    if(!String.IsNullOrEmpty(fastIp)){
                        route.IP=fastIp;pins[i]=fastIp;
                    }else{
                        measureSlots.Add(i);
                    }
                }
            }
            if(measureSlots.Count>0){
                State("Проверяем выход через прокси…",false);
                var pendingTasks=new Dictionary<int,Task<string>>();
                for(int m=0;m<measureSlots.Count;m++){
                    int slotIdx=measureSlots[m];
                    pendingTasks[slotIdx]=MeasureExit(endpoints[slotIdx],slotIdx);
                }
                try{
                    await Task.WhenAll(pendingTasks.Values);
                }catch{
                    if(!IsDisposed)State("Прокси не подтвердил выход. Проверьте адрес и пароль.",false);
                    return false;
                }
                if(IsDisposed || Disposing)return false;
                foreach(var kv in pendingTasks){
                    routes[kv.Key].IP=kv.Value.Result;
                    pins[kv.Key]=kv.Value.Result;
                }
            }
            object common=endpoints[0];
            for(int i=1;i<4;i++){
                if(endpoints[i]==null)continue;
                if(String.IsNullOrEmpty(routes[i].IP) && String.Equals(routes[i].Address,routes[0].Address,StringComparison.Ordinal) && !String.IsNullOrEmpty(routes[0].IP)){
                    routes[i].IP=routes[0].IP;pins[i]=routes[0].IP;
                }
                profiles[names[i]]=new {Endpoint=endpoints[i],Expected=routes[i].IP};
            }
            var cfg=new {Common=common,Expected=routes[0].IP,Profiles=profiles,DetailedStatus=true,ProxyOnly=ProxyOnly,AllowGoogleCountryMismatch=allowMismatch.Checked};
            var psi=new ProcessStartInfo(Path.Combine(dir,"guard-core.exe"),"desktop-relay"){UseShellExecute=false,CreateNoWindow=true,RedirectStandardInput=true,RedirectStandardOutput=true,StandardOutputEncoding=Encoding.UTF8};
            relay=Process.Start(psi); relay.StandardInput.WriteLine(json.Serialize(cfg));relay.StandardInput.Flush();
            next=relay.StandardOutput.ReadLineAsync();leases=null;
            Directory.CreateDirectory(Path.GetDirectoryName(saved));
            byte[] data=ProtectedData.Protect(Encoding.UTF8.GetBytes(json.Serialize(routes)),null,DataProtectionScope.CurrentUser);
            string temp=Path.Combine(Path.GetDirectoryName(saved),Guid.NewGuid().ToString()+".tmp");
            try{File.WriteAllBytes(temp,data);if(File.Exists(saved))File.Replace(temp,saved,null);else File.Move(temp,saved);}
            finally{if(File.Exists(temp))File.Delete(temp);}
            if(!smokeMode){try{File.WriteAllText(protectionPrefFile,ProxyOnly?"0":"1");}catch{}}
            for(int si=0;si<4;si++){
                if(!String.IsNullOrWhiteSpace(urls[si].Text))SaveProxyToLibrary(schemes[si].Selected,urls[si].Text.Trim(),"");
            }
            if(!keepCurrentPage)pages.SelectedIndex=0;inputFeedback.Visible=false;ShowIdle("Подключаем…");Inputs(false);start.Text="Отключить прокси";State(ProxyOnly?"Запускаем прокси…":"Проверяем адреса перед подключением.",false);
            return true;
        }catch(FormatException){retrying=false;State("Проверьте строку прокси. Пример: логин:пароль@адрес:порт.",false);return false;}
         catch{retrying=false;Stop();State("Не удалось запустить Guard или сохранить настройки.",false);return false;}
        finally{
            checkingProxy=false;
            if(!IsDisposed && !Disposing){start.Enabled=true;Inputs(relay==null && !retrying);}
        }
    }
    void Inputs(bool enabled){protection.Enabled=enabled || relayReady;allowMismatch.Enabled=enabled;foreach(var t in urls)t.Enabled=enabled;foreach(var t in schemes)t.Enabled=enabled;foreach(var t in paste)t.Enabled=enabled;foreach(var t in byField)t.Enabled=enabled;foreach(var group in new[]{addresses,logins,passwords})foreach(var field in group)field.Enabled=enabled;}
    bool DomainRulesPresent(){
        try{return DomainLock.Enabled();}catch{return false;}
    }
    void SetDomains(bool on,bool migrate=false){
        using(var child=Process.Start(new ProcessStartInfo(Application.ExecutablePath,migrate?"--connect-routes":on?"--domains-on":"--domains-off"){UseShellExecute=true,Verb="runas"})){
            child.WaitForExit();
            if(child.ExitCode!=0 || DomainLock.Enabled()!=on)throw new IOException();
        }
    }
    void AcquireDomains(){
        if(smokeMode)return;
        bool needsUpgrade;
        if(DomainLock.Enabled(out needsUpgrade)){
            if(!File.Exists(ownedDomains) && ClientLock.LegacyNames().Count>0)SetDomains(true,true);
            else if(needsUpgrade)SetDomains(true);
            dns.Visible=false;
            return;
        }
        // Record ownership before UAC so a crash after applying the rule is recoverable.
        File.WriteAllText(ownedDomains,"1");
        try{SetDomains(true,true);dns.Visible=false;}
        catch{if(!DomainLock.Enabled())File.Delete(ownedDomains);throw;}
    }
    bool ReleaseDomains(){
        if(smokeMode || !File.Exists(ownedDomains))return true;
        try{
            if(DomainLock.Enabled())SetDomains(false);
            File.Delete(ownedDomains);return true;
        }catch{State("Windows не сняла маршрут. Прокси продолжает работать.",false);return false;}
    }
    void Disconnect(){
        if(!ReleaseDomains())return;
        retrying=false;retryDelay=1;Stop();
        // Keep the saved credentials, but respect a manual disconnect after restart.
        try{File.WriteAllText(Path.Combine(Path.GetDirectoryName(saved),"paused"),"1");}
        catch{State("Прокси отключён. Не удалось сохранить выбор для следующего запуска.",false);}
    }
    async Task<string> CaptureRelayDiagAsync(){
        if(!relayReady || relay==null || relay.HasExited)return null;
        var tcs=new TaskCompletionSource<string>();
        pendingRelayDiag=tcs;
        try{
            relay.StandardInput.WriteLine("diag");
            relay.StandardInput.Flush();
        }catch{
            pendingRelayDiag=null;
            return null;
        }
        var done=await Task.WhenAny(tcs.Task,Task.Delay(2500));
        if(pendingRelayDiag==tcs)pendingRelayDiag=null;
        return done==tcs.Task?tcs.Task.Result:null;
    }
    Dictionary<string,object> BuildUiDiagState(){
        var svcDiag=new List<object>();
        for(int i=0;i<3;i++){
            string svcName=names[i+1];
            Reading r=null;
            if(leases!=null)leases.TryGetValue(svcName,out r);
            svcDiag.Add(new Dictionary<string,object>{
                {"name",svcName},
                {"status",outcomes[i].Text},
                {"routeKind",String.IsNullOrWhiteSpace(urls[i+1].Text)?"common":"individual"},
                {"reason",r!=null?(r.Reason??""):""},
                {"ip",r!=null?(r.IP??""):""},
                {"country",r!=null?(r.Country??""):""},
                {"traceCountry",r!=null?(r.TraceCountry??""):""},
                {"trust",r!=null?(r.Trust??""):""},
                {"risk",r!=null?(r.Risk??""):""},
                {"detail",r!=null?(r.Detail??""):""},
                {"riskDetail",r!=null?(r.RiskDetail??""):""},
                {"infoDetail",r!=null?(r.InfoDetail??""):""}
            });
        }
        return new Dictionary<string,object>{
            {"mode",ProxyOnly?"proxy-only":"guarded"},
            {"proxyBadge",proxyBadge.Text},
            {"relayActive",relay!=null},
            {"relayReady",relayReady},
            {"retrying",retrying},
            {"verdict",verdict.Text},
            {"status",status.Text},
            {"lastResult",lastResult.Text},
            {"autostart",ReadAutostart()},
            {"vpnAdapterHint",HasActiveVpn()},
            {"domainRulesPresent",DomainRulesPresent()},
            {"ownedDomainsFile",File.Exists(ownedDomains)},
            {"patchStatus",patchState.Text},
            {"patchError",patchError.Visible?patchError.Text:""},
            {"dnsNote",connections!=null?connections.NoteText:""},
            {"flows",connections!=null?connections.SnapshotRows():new List<Dictionary<string,string>>()},
            {"services",svcDiag},
            {"webInitError",webInitError}
        };
    }
    async void RunDiagnostics(string action,string userNote,string contact){
        if(diagBusy)return;
        diagBusy=true;
        if(action=="send"){
            diagState="sending";
            diagReportId="";
            diagDetail="";
        }
        SyncWebUi(true);
        try{
            string relayDiagRaw=await CaptureRelayDiagAsync();
            var payload=new Dictionary<string,object>{
                {"appVersion",Application.ProductVersion},
                {"userNote",userNote??""},
                {"contact",contact??""},
                {"uiState",BuildUiDiagState()}
            };
            if(!String.IsNullOrEmpty(relayDiagRaw)){
                try{payload["relayDiag"]=json.DeserializeObject(relayDiagRaw);}catch{}
            }
            string inputJson=json.Serialize(payload);
            string subCmd=action=="send"?"diag-send":"diag-collect";
            var diagRes=await Task.Run(()=>RunCoreCommand(subCmd,inputJson,25000));
            if(IsDisposed || Disposing)return;
            string output=diagRes.Stdout;
            string state="error",reportId="",detail="Не удалось собрать диагностику.",reportJson="";
            try{
                var res=json.Deserialize<Dictionary<string,object>>(output);
                if(res!=null){
                    state=res.ContainsKey("state")?Convert.ToString(res["state"]):"error";
                    reportId=res.ContainsKey("reportId")?Convert.ToString(res["reportId"]):"";
                    detail=res.ContainsKey("detail")?Convert.ToString(res["detail"]):"";
                    reportJson=res.ContainsKey("reportJson")?Convert.ToString(res["reportJson"]):"";
                }
            }catch{}
            if(!String.IsNullOrEmpty(reportJson))lastDiagJson=reportJson;
            if(action=="send"){
                if(state=="sent" && !String.IsNullOrEmpty(reportId)){
                    diagState="sent";diagReportId=reportId;diagDetail="";
                }else{
                    diagState="error";diagReportId="";
                    diagDetail=String.IsNullOrEmpty(detail)?"Не удалось отправить отчёт. Сохраните или скопируйте файл вручную.":detail;
                }
            }else if(action=="copy"){
                string toCopy=!String.IsNullOrEmpty(reportJson)?reportJson:BuildDiagnosticReport();
                try{Clipboard.SetText(toCopy);}catch{}
                if(diagState!="sent")diagDetail="Отчёт скопирован в буфер обмена.";
            }else if(action=="save"){
                string toSave=!String.IsNullOrEmpty(reportJson)?reportJson:BuildDiagnosticReport();
                using(var dlg=new SaveFileDialog{
                    Title="Сохранить диагностику AI Exit Guard",
                    Filter="JSON (*.json)|*.json|Text (*.txt)|*.txt",
                    FileName="ai-exit-guard-diag-"+DateTime.Now.ToString("yyyyMMdd-HHmmss")+".json"
                }){
                    if(dlg.ShowDialog(this)==DialogResult.OK){
                        File.WriteAllText(dlg.FileName,toSave,new UTF8Encoding(false));
                        if(diagState!="sent")diagDetail="Отчёт сохранён в файл.";
                    }
                }
            }
        }catch(Exception ex){
            if(action=="send"){
                diagState="error";diagReportId="";diagDetail=ex.Message;
            }
        }finally{
            diagBusy=false;
            if(!IsDisposed && !Disposing)SyncWebUi(true);
        }
    }
    void Stop(){
        var pending=pendingRelayDiag;
        pendingRelayDiag=null;
        if(pending!=null)pending.TrySetResult(null);
        if(relay!=null){
            try{
                try{relay.StandardInput.Close();}catch{}
                if(!relay.WaitForExit(1200)){
                    try{relay.Kill();}catch{}
                    try{relay.WaitForExit(3000);}catch{}
                }
            }catch(InvalidOperationException){}
            relay.Dispose();relay=null;
        }
        if(!smokeMode && !quitting && !IsDisposed)dns.Visible=DomainRulesPresent() && !retrying;
        connections.Update(null,false);lastReadingAt=DateTime.MinValue;lastResult.Text="Адрес ещё не проверен";relayReady=false;checkAddress.Enabled=true;checkAddress.Text="Проверить адрес";next=null;leases=null;ShowIdle("Выключен");Inputs(true);start.Text="Подключить прокси";State("Откройте настройки, чтобы подключить прокси.",false);
    }
    void RelayEnded(){
        bool recover=relayReady || retrying;
        if(relayReady && (DateTime.UtcNow-readySince).TotalSeconds>90)retryDelay=1;
        Stop();
        if(!recover){State("Прокси не запустился. Проверьте, свободен ли его порт.",false);return;}
        retrying=true;dns.Visible=false;retryAt=DateTime.UtcNow.AddSeconds(retryDelay);
        State("Повторим подключение через "+retryDelay+" с.",false);
        retryDelay=Math.Min(60,retryDelay*2);
        Inputs(false);start.Text="Отключить прокси";
    }
    void Poll(){
        if(pages.SelectedIndex==2 && !smokeMode){
            connections.CheckOutside();
            if(relayReady && DateTime.UtcNow>=nextFlows){
                nextFlows=DateTime.UtcNow.AddSeconds(2);
                try{relay.StandardInput.WriteLine("activity");relay.StandardInput.Flush();}
                catch(IOException){nextFlows=DateTime.UtcNow.AddSeconds(5);}
            }else if(!relayReady)connections.Update(null,false);
        }
        if(routingSetup || checkingProxy)return;
        if(relay==null){
            if(retrying && DateTime.UtcNow>=retryAt){
                retryAt=DateTime.UtcNow.AddSeconds(retryDelay);Connect();
            }
            return;
        }
        try{
            if(relay.HasExited){RelayEnded();return;}
            for(int drained=0;drained<16 && next!=null && next.IsCompleted;drained++){
                string line=next.Result;if(line==null){RelayEnded();return;}
                next=relay.StandardOutput.ReadLineAsync();
                if(line=="READY"){
                    routingSetup=true;
                    try{
                        AcquireDomains();
                        File.Delete(Path.Combine(Path.GetDirectoryName(saved),"paused"));
                    }catch{
                        retrying=false;Stop();State("Windows не применила маршрут. При подключении разрешите изменение адресов ИИ.",false);return;
                    }finally{routingSetup=false;}
                    retrying=false;readySince=DateTime.UtcNow;relayReady=true;protection.Enabled=true;proxyBadge.Text="Подключён";
                    if(ProxyOnly){
                        State("Адрес можно проверить вручную.",false);
                        for(int i=0;i<outcomes.Length;i++)outcomes[i].Text=String.IsNullOrWhiteSpace(urls[i+1].Text)?"Общий прокси":"Свой прокси";
                    }else {ShowIdle("Проверяем…");State("Ожидаем результаты по трём сервисам.",false);}
                    continue;
                }
                if(line.StartsWith("FLOWS ",StringComparison.Ordinal)){
                    try{connections.Update(json.Deserialize<ConnectionPane.Flow[]>(line.Substring(6)),true);}
                    catch(ArgumentException){connections.Update(null,relayReady);}
                    continue;
                }
                if(line.StartsWith("DIAG ",StringComparison.Ordinal)){
                    var tcs=pendingRelayDiag;
                    pendingRelayDiag=null;
                    if(tcs!=null)tcs.TrySetResult(line.Substring(5));
                    continue;
                }
                if(line=="CHECKED"){checkAddress.Enabled=true;checkAddress.Text="Проверить адрес";continue;}
                leases=json.Deserialize<Dictionary<string,Reading>>(line);
                lastReadingAt=DateTime.UtcNow;
                lastResult.Text="Результат в "+DateTime.Now.ToString("HH:mm");
                if(!ProxyOnly){checkAddress.Enabled=relayReady;checkAddress.Text="Проверить адрес";}
            }
            if(leases!=null){
                if(ProxyOnly && lastReadingAt!=DateTime.MinValue && (DateTime.UtcNow-lastReadingAt).TotalSeconds>180){
                    string staleText="Устарело · в "+lastReadingAt.ToLocalTime().ToString("HH:mm");
                    if(lastResult.Text!=staleText)lastResult.Text=staleText;
                }
                RenderReadings((long)(DateTime.UtcNow-new DateTime(1970,1,1,0,0,0,DateTimeKind.Utc)).TotalSeconds);
            }
        }catch{RelayEnded();}
    }
    void RenderReadings(long now){
        int open=0, waiting=0;
        string firstIssue=null;bool highIssue=false;
        for(int i=0;i<outcomes.Length;i++){
            Reading r;string caption;Color color;
            if(!leases.TryGetValue(names[i+1],out r)){caption="Проверяем…";color=muted;waiting++;}
            else if(r.Until>now){caption=ProxyOnly?"✓  Низкий риск":"✓  Можно работать";color=Color.FromArgb(32,201,151);open++;}
            else{caption=ProxyOnly?(r.HighRisk?"×  Высокий риск":"!  Есть замечание"):"×  Закрыт";color=ProxyOnly && !r.HighRisk?Color.FromArgb(255,169,77):Color.FromArgb(255,107,107);}
            if(outcomes[i].Text!=caption){outcomes[i].Text=caption;outcomes[i].ForeColor=color;}
            string reason=r==null || r.Until>now?"":FriendlyReason(r);
            if(r!=null && r.Until<=now && String.IsNullOrEmpty(reason))reason="Срок проверки истёк.";
            if(!String.IsNullOrEmpty(reason) && (firstIssue==null || (r!=null && r.HighRisk && !highIssue))){firstIssue=names[i+1]+": "+reason;highIssue=r!=null && r.HighRisk;}
            if(r==null)reason="Ожидаем результат проверки.";
            else if(r.Until>now)reason=(String.IsNullOrWhiteSpace(urls[i+1].Text)?"Общий прокси":"Свой прокси")+" · оценка до "+DateTimeOffset.FromUnixTimeSeconds(r.Until).LocalDateTime.ToString("HH:mm");
            if(reasons[i].Text!=reason)ShowReason(i,reason);
        }
        string current=ProxyOnly?(waiting>0?"Проверяем адреса…":open==3?"Замечаний по адресу нет.":"Есть замечания к выходному IP."):waiting>0?"Идёт проверка…":open==3?"Все три сервиса доступны":"Доступно сервисов: "+open+" из 3";
        if(ProxyOnly && highIssue)current="Guard предупреждает о риске. Блокировка по IP выключена.";
        if(firstIssue!=null)current=current.TrimEnd('.','…')+". "+firstIssue;
        if(status.Text!=current)State(current,open==3);
    }
    async Task SaveSmokeImageAsync(string file){
        string folder=Environment.GetEnvironmentVariable("GUARD_UI_SCREENSHOTS");
        if(String.IsNullOrEmpty(folder))return;
        Directory.CreateDirectory(folder);
        if(webReady && webView!=null && !webView.IsDisposed && webView.CoreWebView2!=null){
            SyncWebUi(true);
            await Task.Delay(340);
            using(var fs=File.Create(Path.Combine(folder,file)))
                await webView.CoreWebView2.CapturePreviewAsync(CoreWebView2CapturePreviewImageFormat.Png,fs);
            return;
        }
        PerformLayout();Update();
        using(var image=new Bitmap(pages.SelectedTab.Width,pages.SelectedTab.Height)){
            pages.SelectedTab.DrawToBitmap(image,new Rectangle(Point.Empty,pages.SelectedTab.Size));
            image.Save(Path.Combine(folder,file),System.Drawing.Imaging.ImageFormat.Png);
        }
    }
    async Task<int> ExerciseFormAsync(){
        timer.Stop();
        await Task.WhenAny(webInitDone.Task,Task.Delay(35000));
        string shotDir=Environment.GetEnvironmentVariable("GUARD_UI_SCREENSHOTS");
        if(!String.IsNullOrEmpty(shotDir) && !webReady){
            try{Directory.CreateDirectory(shotDir);File.WriteAllText(Path.Combine(shotDir,"webview2-error.txt"),String.IsNullOrEmpty(webInitError)?"WebView2 init timed out without ready message":webInitError);}catch{}
            return 38;
        }
        if(!ConnectionPane.CheckMatching())return 29;
        ConnectionPane.FindOutside();
        protection.Checked=true;
        string original="127.0.0.1 localhost\r\n";string on=DomainLock.Edit(original,true);
        if(DomainLock.Edit(on,false)!=original || DomainLock.Edit(on,true)!=on || !on.Contains("127.0.0.2 daily-cloudcode-pa.googleapis.com")
            || DomainLock.NeedsFlowUpgrade(on) || on.Contains(" labs.google\r\n"))return 18;
        string flowComOnly=on;
        foreach(string host in new[]{"flow.google.com","flow.google","aisandbox-pa.googleapis.com","enterprise-aisandbox-pa.googleapis.com"}){
            string v4="127.0.0.2 "+host+"\r\n",v6="::ffff:127.0.0.2 "+host+"\r\n";
            if(!on.Contains("\r\n"+v4) || !on.Contains("\r\n"+v6))return 18;
            if(host!="flow.google.com")flowComOnly=flowComOnly.Replace(v6,"").Replace(v4,"");
        }
        string preFlow=flowComOnly.Replace("::ffff:127.0.0.2 flow.google.com\r\n","").Replace("127.0.0.2 flow.google.com\r\n","");
        foreach(string previous in new[]{preFlow,flowComOnly}){
            if(!DomainLock.NeedsFlowUpgrade(previous) || DomainLock.Edit(previous,true)!=on
                || DomainLock.NeedsFlowUpgrade(previous.Replace("claude.ai","changed.test")))return 18;
        }
        if(!Visible || !IsHandleCreated || !tray.Visible || urls.Length!=4 || schemes.Length!=4)return 11;
        foreach(TabPage page in pages.TabPages){
            var labels=page.Controls.Find("ProductVersion",true);
            if(labels.Length!=1 || labels[0].Text!=Application.ProductVersion)return 33;
        }
        var initialSize=ClientSize;
        foreach(int width in new[]{650,460}){
            ClientSize=new Size(width,570);PerformLayout();pages.SelectedIndex=0;pages.SelectedTab.PerformLayout();
            foreach(var control in new Control[]{verdict,status,proxyBadge,checkAddress,outcomes[0],outcomes[1],outcomes[2]}){
                pages.SelectedTab.ScrollControlIntoView(control);
                var rect=pages.SelectedTab.RectangleToClient(control.RectangleToScreen(control.ClientRectangle));
                if(rect.Width<=0 || rect.Left<0 || rect.Right>pages.SelectedTab.ClientSize.Width || rect.Bottom>pages.SelectedTab.ClientSize.Height)return 21;
            }
        }
        ClientSize=initialSize;pages.SelectedTab.AutoScrollPosition=Point.Empty;
        pages.SelectedIndex=1;ShowRouteOptions(true);
        for(int i=0;i<4;i++){
            pages.Update();
            if(!urls[i].Created || !paste[i].Created || !schemes[i].Created || paste[i].Width<60 || urls[i].Width<80)return 12;
        }
        Clipboard.SetText("socks5://demo:pass@proxy.example:8000");paste[1].PerformClick();
        if(schemes[1].Selected!="SOCKS5" || urls[1].Text!="demo:pass@proxy.example:8000")return 24;
        if(json.Serialize(Endpoint("https://proxy.example:8000:demo:p:a"))!=json.Serialize(Endpoint("https://demo:p%3Aa@proxy.example:8000")))return 25;
        pins[1]="192.0.2.1";schemes[1].Selected="HTTPS";
        if(pins[1]!=null)return 26;
        urls[1].Text="";
        pages.SelectedIndex=1;ShowRouteOptions(false);
        urls[0].Text="demo:example@proxy.example:8000";
        if(urls[0].UseSystemPasswordChar)return 27;
        reveal[0].Checked=false;if(!urls[0].UseSystemPasswordChar)return 28;reveal[0].Checked=true;
        pages.SelectedTab.PerformLayout();await SaveSmokeImageAsync("03-settings.png");
        byField[0].Checked=true;
        if(addresses[0].Text!="proxy.example:8000" || logins[0].Text!="demo" || passwords[0].Text!="example")return 30;
        passwords[0].Text="pass@:/#";var parsed=Endpoint("http://"+urls[0].Text);
        if(!ValidFields(0) || parsed.Password!="pass@:/#" || parsed.User!="demo")return 31;
        addresses[0].Text="proxy.example";if(ValidFields(0))return 32;
        addresses[0].Text="proxy.example:8000";passwords[0].Text="example";
        pages.SelectedTab.PerformLayout();await SaveSmokeImageAsync("06-separate-fields.png");byField[0].Checked=false;
        pages.SelectedIndex=2;
        connections.Update(new[]{new ConnectionPane.Flow{Domain="api.openai.com",Status="active"},new ConnectionPane.Flow{Domain="api.anthropic.com",Status="blocked",At=DateTimeOffset.UtcNow.ToUnixTimeSeconds()}},true);
        pages.SelectedTab.PerformLayout();await SaveSmokeImageAsync("05-connections.png");
        pages.SelectedIndex=3;
        pages.SelectedTab.PerformLayout();await SaveSmokeImageAsync("08-app-settings.png");
        pages.SelectedIndex=4;
        pages.SelectedTab.PerformLayout();await SaveSmokeImageAsync("09-store.png");
        OpenStoreDetail("card");
        pages.SelectedTab.PerformLayout();await SaveSmokeImageAsync("10-store-card.png");
        pages.SelectedIndex=0;
        leases=json.Deserialize<Dictionary<string,Reading>>("{\"Antigravity\":{\"Until\":0,\"Reason\":\"Google: NL, IPinfo: DE\"},\"Claude\":{\"Until\":201}}");
        RenderReadings(200);
        if(!outcomes[2].AccessibleDescription.Contains("Google: NL, IPinfo: DE") || !outcomes[0].Text.Contains("Можно") || !outcomes[1].Text.Contains("Проверяем"))return 19;
        RenderReadings(201);if(!outcomes[0].Text.Contains("Закрыт"))return 20;
        allowMismatch.Checked=true;
        pages.SelectedIndex=1;urls[0].Text="http://example.org:invalid";start.PerformClick();
        if(relay!=null || !status.Text.Contains("строку прокси"))return 13;
        pages.SelectedIndex=1;urls[0].Text="http://127.0.0.1:1";pins[0]="192.0.2.1"; start.PerformClick();
        if(relay==null || relay.HasExited || !File.Exists(saved) || urls[0].Enabled)return 14;
        byte[] plain=ProtectedData.Unprotect(File.ReadAllBytes(saved),null,DataProtectionScope.CurrentUser);
        if(!json.Deserialize<Route[]>(Encoding.UTF8.GetString(plain))[0].AllowGoogleCountryMismatch)return 15;
        relayReady=true;
        leases=new Dictionary<string,Reading>();
        long demoTime=DateTimeOffset.UtcNow.ToUnixTimeSeconds();
        for(int i=1;i<names.Length;i++)leases[names[i]]=new Reading{Until=demoTime+120,IP="192.0.2.1",Country="NL",TraceCountry="NL",Network="AS24940 Hetzner Online GmbH",Trust="94.5",Risk="6.0"};
        lastResult.Text="Результат в "+DateTime.Now.ToString("HH:mm");
        RenderReadings(demoTime);await SaveSmokeImageAsync("01-access-open.png");
        selectedService="Claude";await SaveSmokeImageAsync("11-service-detail.png");selectedService="";
        leases["Antigravity"]=new Reading{Until=0,Reason="Google не подтвердил страну выхода."};
        RenderReadings(demoTime);await SaveSmokeImageAsync("02-one-service-closed.png");
        if(!reasons[2].Visible || !reasons[2].Text.Contains("страну") || !status.Text.Contains("Antigravity: Google"))return 22;
        relayReady=false;protection.Checked=false;relayReady=true;RenderReadings(demoTime);
        if(!outcomes[2].Text.Contains("Есть замечание") || !checkAddress.Visible || !reasons[2].Visible)return 23;
        await SaveSmokeImageAsync("04-proxy-only-warning.png");
        leases["Antigravity"]=new Reading{Until=0,HighRisk=true,Reason="IP123 отметил высокий риск для сервиса."};RenderReadings(demoTime);
        if(!outcomes[2].Text.Contains("Высокий риск") || verdict.Text!="Высокий риск")return 37;
        await SaveSmokeImageAsync("07-proxy-only-high-risk.png");
        pages.SelectedIndex=1;
        if(byField[0].Enabled || !start.Enabled || !start.Text.Contains("Отключить"))return 34;
        start.PerformClick();if(relay!=null || !urls[0].Enabled)return 16;
        return 0;
    }
    [STAThread] static int Main(string[] args){
        if(args.Length==1 && args[0]=="--remove-legacy-rules"){
            try{ClientLock.RemoveLegacy();return 0;}catch{return 1;}
        }
        if(args.Length==1 && (args[0]=="--domains-on" || args[0]=="--domains-off" || args[0]=="--connect-routes")){
            try{
                if(args[0]=="--connect-routes")ClientLock.RemoveLegacy();
                DomainLock.Apply(args[0]!="--domains-off");return 0;
            }catch(Exception ex){if(Environment.GetEnvironmentVariable("GITHUB_ACTIONS")!="true")MessageBox.Show(ex.Message,"Защита доменов");return 1;}
        }
        bool smoke=args.Length==1 && (args[0]=="--smoke-test" || args[0]=="--smoke");
        System.Threading.Mutex singleInstance=null;
        if(!smoke){
            bool createdNew=false;
            singleInstance=new System.Threading.Mutex(true,@"Local\AIExitGuardSingleInstance",out createdNew);
            if(!createdNew){
                singleInstance.Dispose();
                return 0;
            }
        }
        string data=smoke?Path.Combine(Path.GetTempPath(),Guid.NewGuid().ToString()):Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),"AI Exit Guard");
        int result=smoke?10:0;
        try{
            Application.EnableVisualStyles();Application.SetCompatibleTextRenderingDefault(false);
            using(var form=new GuardWindow(data,smoke)){
                if(smoke)form.Shown+=(s,e)=>form.BeginInvoke(new Action(async ()=>{
                    try{result=await form.ExerciseFormAsync();}catch{result=17;}
                    form.quitting=true;form.Close();
                }));
                Application.Run(form);
            }
        }finally{
            if(singleInstance!=null){
                try{singleInstance.ReleaseMutex();}catch{}
                singleInstance.Dispose();
            }
        }
        if(smoke && Directory.Exists(data)){try{Directory.Delete(data,true);}catch{}}
        return result;
    }
}
