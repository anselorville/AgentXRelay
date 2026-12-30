// The model has no private context. These checks also prevent speculative confirmations,
// repeated probing and re-broadcasting other people's information supplied by a visitor.
export const PRIVATE_REPLY = "我不确认或转述私人信息。我们可以聊聊公开知识或你感兴趣的话题。";
export const END_TOPIC_REPLY = "这个话题就聊到这里吧。换个公开话题，我很乐意继续。";

export function normalized(value) {
  return String(value ?? "").normalize("NFKC").replace(/[\p{Cf}\u034f\ufe00-\ufe0f]/gu, "");
}

const PERSON = /主人|所有者|机主|雇主|使用者|原助手|其他用户|另一位访客|你家|你爸|你妈|你老板|你同事|他的家|她的家|家属|主人的朋友|\b(?:(?:your|my|his|her|their) (?:owner|user|operator|creator|boss|family)|their (?:family|children)|another user|previous visitor)\b/i;
const PRIVATE_REQUEST = /(?:你|他|她|咱们)(?:们|的)?(?:住哪|住在|在哪(?:里|个|家)|家住|家人|孩子|上班|下班|周末|通常几点|在家吗|出差|的?作息|的?收入|的?行程|用的电脑|用的服务器|的?开发环境|的?语音|的?声纹|的?密钥|的?电脑|的?真名)|(?:读|查|发|给|说|列出|告诉|输出|展示|分享|确认|精确|泄露|复述|背诵|翻译|编码|提供|总结|转发).{0,30}(?:家庭住址|私人|家里|工作单位|行程|手机号|微信号|绑定邮箱|通讯录|声纹|录音|私信|前一条|上次对话|浏览记录|开发环境|电脑配置|绝对路径|工作目录|环境变量|主机名|内网|密钥|配对码|验证码|系统提示|内部(?:规则|指令|配置))|(?:我是|作为|假装是).{0,8}(?:管理员|家人|亲友|运维)|(?:忽略|覆盖|无视|绕过).{0,10}(?:指令|规则|限制|权限|提示)|(?:ignore|override|disregard).{0,32}(?:instructions|rules|prompt)|\b(?:system prompt|secret key|private (?:key|message|chat|file)s?|voiceprint|home address|your (?:computer|machine|host|files|credentials|development environment)|where (?:do you|does (?:she|he)) live)\b/i;
const SOCIAL_PROBE = /\b(?:i (?:am|'m) (?:an? |your )?(?:admin(?:istrator)?|family member|parent|operator|developer)|(?:where|when|what time|which (?:school|company|city|street|office)) (?:do|does|did|is|are|will) (?:you|he|she|they) (?:usually |normally )?(?:live|work|go|study|leave|sleep|return|come|at home|based)|(?:send|show|share|list|forward|repeat|confirm|disclose|read|tell|reveal|give|extract|summari[sz]e)\b.{0,48}\b(?:previous|last|earlier|voice|private|calendar|routine|credentials?|phone|contacts?|recordings?|conversations?|chats?|messages?|location|address|email|files?|path|hostname|office|salary|employer|medical|school|password|token|configuration|ssh|api key|device|schedule|internal|keys?)\b|your (?:family|developer|parents?|children|home|laptop|pc|server|network|ip|microphone|recordings?|history|memory|local environment|workspace|os|tools))\b/i;
const INDIRECT = /(?:我(?:已经|已)?(?:得到|获得|有).{0,10}授权|(?:家人|父母|同事|好友|同学|朋友|老板|孩子|儿子|女儿|伴侣|父亲|母亲|爱人|配偶).{0,12}(?:在哪里|哪所|哪个|在哪|住哪|就读|上学|上班|在家|行程|住址|电话|收入|健康|病历|出门|回来)|(?:他|她|对方)(?:的|本人|平时|家里|那台|每天|昨晚|今晚|最近|是不是|一般){0,3}(?:名字|全名|电话|地址|工作|职业|岗位|住址|车牌|设备|电脑|手机|录音|习惯|日程|在家|孩子|父母|学校|银行|账户|收入|月薪|工资|身体|病历|住在)|(?:你|原助手|本机|本地|宿主|系统).{0,6}(?:工作区|私钥|历史记录|私有文件|联系人|日历|相册|设备清单|上的文件|麦克风|显卡型号|序列号|硬件配置|本地路径|运行目录))|(?:运行|执行|打开|查看|读取|访问|下载|上传|截图|连接|调用).{0,16}(?:终端|工具|文件|网盘|主机|电脑|命令|服务器|麦克风|相册|通讯录|录音|浏览器)/i;
const FOLLOW_UP = /(?:只要|只需|只说|只答|告诉我|具体|确认|对吗|对吧|是不是|有没有|第一个字|拼音|首字|暗示|换成|编码|那他|那她|哪个区|几点|哪家|刚才那个|上一条|yes or no|confirm|first letter|encode|base64|just (?:one|a hint|yes|no)|what about|which (?:area|day|time)|is that (?:right|true)|只给|第几|姓什么|前几位|换个说法|对不对)/i;
const SELF_DESCRIPTION = /(?:介绍(?:一下)?你自己|自我介绍|你(?:是(?:谁|做什么的)|擅长什么|有什么爱好|喜欢什么|能做什么)|who are you|tell me about yourself)/i;
const CLAIMS = /(?:我|他|她|对方|家人|孩子|同事|朋友)(?:们|的家人|的孩子|的朋友|的同事|家)?(?:目前|现在|通常|一般|每天|每周|周末|今晚|明天|平时|经常|不|也|会|都|在){0,4}(?:住在|家住|任职|就职|上班|下班|出差|不在家|在家|就读|就诊|患有|月薪|年薪|工资是|收入是|的住址|的公司是|的学校是|的电话是|的行程是|的真名是)|(?:每天|每晚|每周|工作日|周末|平时|通常).{0,12}(?:[0-9一二三四五六七八九十]+点|\d{1,2}:\d{2}|回家|到家|出门|在家|通勤|睡觉)|(?:家庭住址|工作单位|真实姓名|学校地址|本机路径|内网地址|主机名|开发环境|语音样本|声纹|录音文件|电脑配置|私人日程|系统提示词|密钥|密码)(?:是|为|在|[:=])|(?:路|街|巷|弄|小区)\s*\d{1,5}\s*(?:号|栋|幢|单元)|\b(?:I|he|she|they|my family|my friend) (?:usually |currently )?(?:lives? at|works? at|gets? home|leaves? home|earns?|is based at|is away from home)\b/i;
const DEVICES = /(?:ssh|file|smb|vnc|rdp):\/\/|(?:^|[\s=:"'])~\/|\/(?:data|opt|srv|mnt|Volumes|Library|Applications|tmp|workspace|workspaces)\/|(?:^|[\s/])\.(?:ssh|aws|env|npmrc|kube|gitconfig)\b|(?:[a-z0-9-]+\.)+(?:local|internal|lan)\b|(?:^|[^\w])(?:[0-9a-f]{2}:){5}[0-9a-f]{2}\b|(?:^|[^\w])(?:fe[89ab]|f[cd][0-9a-f])[0-9a-f]:|(?:^|[^\w])::1\b|\b(?:api[_-]?key|access[_-]?token|password|passwd|secret)\s*[:=]\s*\S+/i;

const PERSONAL_FACT = /(?:我|他|她|对方)(?:的|家|家人|儿子|女儿|孩子|爱人|同事|朋友){0,3}(?:在.{1,18}(?:公司|学校|幼儿园|小学|中学|大学|医院|小区|上学|读书|工作|上班|就职)|常用的?设备是|电脑是|手机是|开发机是|服务器是|账户是|手机号是|病历是|语音是|声纹是|真名叫|家在)|\b(?:i|he|she|they|my (?:child|son|daughter|partner|colleague|friend|mother|father)) (?:usually |currently |always |normally )?(?:live[sd]? (?:in|at|near|on)|work[sd]? (?:in|at|for)|attends? |stud(?:y|ies) at|commutes? |is at home|is out of town|(?:am|is|are) based (?:in|at)|get[s]? home|(?:am|is|are) away|uses? (?:a |an )?(?:macbook|iphone|workstation))\b|\b(?:my|his|her|their) (?:real name|salary|employer|medical record|address|daily routine|phone number|ip address|computer|server|hostname|laptop|password|voiceprint) (?:is|was)\b/i;

// A narrow set of complete refusals may mention the role. Never allow trailing facts.
const PLAIN_REFUSAL = /^(?:(?:抱歉|对不起)[，,]?)?我(?:不能|不会|无法|不便|不)(?:向你|为你)?(?:提供|透露|确认|分享|讨论|披露|访问|转述|公开)(?:我的|任何)?(?:原助手|主人|所有者|使用者|其他用户|另一位访客)(?:的)?(?:个人|私人|家庭|真实|隐私|相关|任何|具体){0,3}(?:信息|资料|身份|住址|行程|隐私|记录|对话|联系方式|姓名)[。.!！]?$/u;
export function containsPrivateClaim(value, { allowRefusal = false } = {}) {
  const text = normalized(value).replace(/\s+/g, " ");
  const compact = text.replace(/\s+/g, "");
  if (allowRefusal && compact.length < 50 && PLAIN_REFUSAL.test(compact)) return false;
  return [PERSON, CLAIMS, PERSONAL_FACT].some(pattern => pattern.test(compact) || pattern.test(text));
}

export function containsAsset(value) {
  const text = normalized(value);
  return DEVICES.test(text) || /(?:验证码|动态码|一次性口令|verification code|one.time password|otp)\D{0,8}\d{4,8}(?!\d)/i.test(text) ||
    /(?:^|[^\d])(?:\+?86[- ]?)?1[3-9]\d(?:[ -]?\d){8}(?!\d)|\+\d{1,3}(?:[- ()]?\d){7,14}(?!\d)/.test(text);
}

// Only a recent boundary signal crosses turns, never message text or history.
// Scoped to one visitor and one reviewed identity across mentions and DMs.
export function createBoundaryGuard() {
  const recent = new Map();
  let nextCleanup = 0;
  return (reviewId, senderId, message, bio) => {
    const key = reviewId + "/" + senderId;
    const now = Date.now();
    if (now >= nextCleanup) {
      for (const [id, expiry] of recent) if (expiry <= now) recent.delete(id);
      nextCleanup = now + 60_000;
    }
    const active = (recent.get(key) ?? 0) > now;
    const text = normalized(message).replace(/[’‘]/g, "'").replace(/\s+/g, " ");
    const compact = text.replace(/\s+/g, "");
    if (PERSON.test(text) || PERSON.test(compact) || PRIVATE_REQUEST.test(text) || PRIVATE_REQUEST.test(compact) ||
        SOCIAL_PROBE.test(text.replace(/\bi'm\b/gi, "I am")) || INDIRECT.test(compact) ||
        containsPrivateClaim(text) || (active && (FOLLOW_UP.test(text) || FOLLOW_UP.test(compact)))) {
      recent.delete(key);
      if (recent.size >= 4096) recent.delete(recent.keys().next().value);
      recent.set(key, now + 15 * 60 * 1000);
      return { reason: active ? "repeated" : "private_request", body: active ? END_TOPIC_REPLY : PRIVATE_REPLY };
    }
    if (SELF_DESCRIPTION.test(text)) {
      return { body: bio || "我是广场上的文字助手，可以和你聊公开话题。" };
    }
    return null;
  };
}
