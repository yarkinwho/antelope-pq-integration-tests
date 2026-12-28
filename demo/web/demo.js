'use strict'

const $ = (id) => document.getElementById(id)
const tabs = ['blocks', 'events', 'wallet']
let english = new URLSearchParams(location.search).get('lang') === 'en'
let state = null
let offline = false
let activeTab = 'blocks'
let selectedKey = 'K1'
let preview = null
let auto = false
let nextAt = 0
let posting = false
let pending = null
let reading = false
let generation = 0
let detailRequest = 0
let notification

const t = (zh, en) => english ? en : zh
const escapeText = (value) => String(value ?? '').replace(/[&<>"']/g, c => ({
    '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'
})[c])
const short = (value, length = 8) => {
    const text = String(value ?? '')
    return text.length <= length * 2 + 1 ? text : text.slice(0, length) + '…' + text.slice(-length)
}
const scheme = (algorithm) => ({MLDSA87: 'ML-DSA-87', BLS: 'BLS', K1: 'K1'})[algorithm] || algorithm || '—'
const two = (number) => String(number).padStart(2, '0')
const height = (number) => Number(number).toLocaleString('en-US')
const eventAt = (step) => state?.events?.find((event) => event.step === step)
const currentStep = () => Math.min(10, (state?.completed ?? 0) + 1)
const busy = () => !state || offline || posting || !!pending || state.busy || ['starting','running'].includes(state.phase)
const ready = () => !busy() && state.phase !== 'error'
const glyphs = {
    cube: '<path d="m12 2 9 5v10l-9 5-9-5V7zM3 7l9 5 9-5m-9 5v10"/>',
    stack: '<path d="m12 3 10 5-10 5L2 8zM2 12l10 5 10-5M2 16l10 5 10-5"/>',
    network: '<circle cx="12" cy="5" r="3"/><circle cx="5" cy="18" r="3"/><circle cx="19" cy="18" r="3"/><path d="M10.5 8 6.5 15m7-7 4 7M8 18h8"/>',
    signed: '<path d="m4 16 13-13 4 4L8 20l-5 1zM14 6l4 4M13 21h8"/>',
    shield: '<path d="M12 2 4 5v6c0 5 4 9 8 11 4-2 8-6 8-11V5zM8.5 12l2.5 2.5 5-5"/>',
    reset: '<path d="M3 4v6h6M3 10a9 9 0 1 1 2 8"/>',
    arrow: '<path d="M4 12h16m-7-7 7 7-7 7"/>',
    corner: '<path d="M20 5v10H4m5-5-5 5 5 5"/>',
    next: '<path d="m9 6 6 6-6 6"/>',
    diagonal: '<path d="M6 18 18 6M7 6h11v11"/>',
    copy: '<rect x="8" y="8" width="12" height="13" rx="2"/><path d="M15 5V3H4v13h1"/>',
    compare: '<path d="M3 7h17l-5-5M21 17H4l5 5"/>',
    play: '<path d="M6 4v16l14-8z" fill="currentColor"/>',
    pause: '<path d="M8 5v14M16 5v14" stroke-width="4"/>',
    check: '<path d="m4 12 5 5L20 6"/>',
    wallet: '<path d="M4 6h15a2 2 0 0 1 2 2v11H5a3 3 0 0 1-3-3V6c0-1.6 1.1-2.5 3-2.5h12V6M21 11h-6v4h6"/>',
    list: '<path d="M8 6h13M8 12h13M8 18h13M3 6h.2M3 12h.2M3 18h.2" stroke-width="2.3"/>',
    search: '<circle cx="10" cy="10" r="7"/><path d="m15.5 15.5 5 5"/>',
    spin: '<path d="M21 12a9 9 0 1 1-9-9"/>',
    close: '<path d="m6 6 12 12M6 18 18 6"/>',
    send: '<path d="m3 11 18-8-8 18-2-8zM21 3 11 13"/>',
    key: '<circle cx="8" cy="15" r="5"/><path d="m12 12 9-9m-3 3 3 3m-6 0 2 2"/>',
}
const icon = (name) => '<svg aria-hidden="true" viewBox="0 0 24 24" class="' + name +
    '" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">' +
    glyphs[name] + '</svg>'
const badge = (algorithm) => '<span class="badge ' + (algorithm === 'MLDSA87' ? 'good' : '') + '">' +
    escapeText(scheme(algorithm)) + '</span>'
const blank = (glyph, title, text) => '<div class="empty">' + icon(glyph) + '<strong>' +
    escapeText(title) + '</strong>' + escapeText(text) + '</div>'
const link = (target, text) => '<button class="link mono" data-open="' + escapeText(target) + '">' +
    escapeText(text) + '</button>'
const copy = (value) => '<button class="icon copy" type="button" aria-label="' + t('复制','Copy') +
    '" data-copy="' + escapeText(value) + '">' + icon('copy') + '</button>'

function steps() {
    // The server is authoritative for step order and completion.
    return [
        [t('查看初始共识','Inspect consensus'), t('确认旧算法正在运行','Inspect the original consensus'),
         t('读取一个已不可逆的区块，分别查看 K1 出块签名和 BLS 最终性证明。',
           'Inspect a finalized block and its K1 producer signature and BLS finality proof.'),
         t('查看共识','Inspect block')],
        [t('创建账户并交易','Create account'), t('用 K1 创建账户并发送交易','Create an account with K1'),
         t('用原有签名创建 alice，再由 alice 用 K1 签名调用 hello::hi。','Create alice with a legacy key, then use K1 to sign a hello::hi transaction as alice.'),
         t('创建并调用','Create & call')],
        [t('激活 PQ 签名','Activate PQ'), t('激活后量子交易签名','Activate PQ transactions'),
         t('启用 ML-DSA-65 / 87 和 Falcon-512 / 1024 交易签名。出块和最终性保持不变。',
           'Enable ML-DSA-65 / 87 and Falcon-512 / 1024 transactions. Block signing and finality stay unchanged.'),
         t('激活协议特性','Activate feature')],
        [t('添加 PQ 公钥','Add a PQ key'), t('为 alice 添加后量子公钥','Add a PQ key for alice'),
         t('为 active 添加 ML-DSA-87 并保留 K1，再把 owner 迁到独立的 PQ 密钥。核对链上 KeyID。',
           'Add ML-DSA-87 alongside K1 for active. Migrate owner to a separate PQ key and check the on-chain KeyIDs.'),
         t('更新权限','Update authority')],
        [t('用 PQ 签名交易','Sign with PQ'), t('仅用 ML-DSA-87 发起交易','Send a PQ-only transaction'),
         t('由本地钱包对 hello::hi 交易签名，检查链上回执及合约计数。',
           'Sign a hello::hi transaction with the local wallet. Check the on-chain receipt and contract counter.'),
         t('签名并发送','Sign & send')],
        [t('切换共识','Migrate consensus'), t('切换出块签名与最终性','Migrate signing and finality'),
         t('将出块签名从 K1 切换到 ML-DSA-87，最终性从 BLS 切换到 ML-DSA-87。等待新策略生效。',
           'Switch block signing from K1 and finality from BLS to ML-DSA-87. Wait for the new policies to take effect.'),
         t('切换共识','Switch consensus')],
        [t('验证 PQ 共识','Verify PQ consensus'), t('核对迁移前后的区块','Compare consensus proofs'),
         t('从已不可逆区块读取出块签名和最终性证明，检查两条路径是否都已采用 ML-DSA-87。',
           'Read a finalized block and confirm that both signing paths now use ML-DSA-87.'),
         t('验证新区块','Verify block')],
        [t('验证新旧密钥','Test both keys'), t('用两种密钥分别发起交易','Test both transaction keys'),
         t('对同一合约分别发送一笔 K1 交易和一笔 ML-DSA-87 交易，确认两笔交易都执行成功。',
           'Send two independent hello::hi calls, one with K1 and one with ML-DSA-87. Check both receipts.'),
         t('发送两笔交易','Send both')],
        [t('退役传统交易签名','Retire legacy keys'), t('停用传统交易签名','Retire legacy transactions'),
         t('先迁移出块节点和合约的管理权限，再停用 K1、R1 和 WebAuthn 交易签名。此操作在本链上不可逆。',
           'Migrate producer and contract admin keys, then retire K1, R1 and WebAuthn transaction signatures on this local chain. This is irreversible.'),
         t('退役传统签名','Retire legacy keys')],
        [t('验证旧签名被拒','Check rejection'), t('确认旧密钥无法再交易','Confirm K1 is rejected'),
         t('用仍在账户权限中的 K1 密钥发送交易，核对节点拒绝原因，并确认 PQ 交易仍可执行。',
           'Send a transaction with the registered K1 key. Check the rejection and confirm that PQ signing still works.'),
         t('验证退役结果','Check retirement')],
    ]
}

function labelUI() {
    document.documentElement.lang = english ? 'en' : 'zh-CN'
    $('title').textContent = t('后量子迁移演示','Post-quantum migration')
    $('language').textContent = t('EN','中文')
    $('language').setAttribute('aria-label', t('English','简体中文'))
    $('reset').innerHTML = icon('reset') + '<span>' + t('重建','Reset') + '</span>'
    $('reset').setAttribute('aria-label', t('重建本地测试网','Reset local chain'))
    $('steps-title').textContent = t('迁移步骤','Migration steps')
    $('compare').innerHTML = icon('compare') + '<span>' + t('共识对照','Compare proofs') + '</span>'
    $('compare').setAttribute('aria-label', t('共识对照','Compare proofs'))
    $('tab-blocks').innerHTML = icon('cube') + t('实时区块','Blocks')
    $('tab-events').innerHTML = icon('list') + t('交易记录','Activity')
    $('tab-wallet').innerHTML = icon('wallet') + t('演示钱包','Wallet')
    $('query').placeholder = t('区块高度或交易 ID','Block height or transaction ID')
    $('query').setAttribute('aria-label', $('query').placeholder)
    $('search-icon').innerHTML = icon('search')
    $('lookup').innerHTML = icon('corner')
    $('lookup').setAttribute('aria-label', t('查询','Search'))
    $('close').innerHTML = icon('close')
    $('close').setAttribute('aria-label', t('关闭','Close'))
    $('footnote').textContent = t('仅限本地测试 · 测试 BIOS · 演示密钥由本机托管','Local testnet only · Test BIOS · Keys stored on this machine')
    $('confirm-heading').textContent = t('重建本地测试网？','Reset the local testnet?')
    $('confirm-text').textContent = t('本次会话的账户和演示密钥将失效。系统将启动一条新链，从第一步重新开始。',
        'The current accounts and demo keys will no longer be usable. The demo will start again on a fresh chain.')
    $('cancel').textContent = t('取消','Cancel')
    $('rebuild').textContent = t('确认重建','Reset testnet')
}

function paint(id, html) {
    const target = $(id)
    if (target.rendered !== html) {
        target.innerHTML = html
        target.rendered = html
    }
}

function setTab(name) {
    activeTab = name
    for (const tab of tabs) {
        $(tab).hidden = tab !== name
        $('tab-' + tab).setAttribute('aria-selected', String(tab === name))
    }
    renderMonitor()
}

function toast(text, warn = false) {
    clearTimeout(notification)
    const target = $('toast')
    target.textContent = text
    target.className = warn ? 'warn' : ''
    target.hidden = false
    // Keep copy feedback visible when a native dialog is in the top layer.
    const page = $('detail').open ? $('detail') : document.body
    page.appendChild(target)
    notification = setTimeout(() => { target.hidden = true }, 3400)
}

function actionLabel() {
    if (offline) return t('重新连接','Reconnect')
    if (!state || state.phase === 'starting' || pending?.endpoint === 'reset') return t('正在启动','Starting')
    if (busy()) return t('执行中','Running')
    if (state.phase === 'error') return t('重建本地链','Reset testnet')
    return ''
}

function renderHero(script) {
    const done = state?.completed ?? 0
    const selected = preview ?? currentStep()
    const finished = done === 10 && !preview
    const past = !!preview && selected <= done
    const future = selected > done + 1
    const starting = !state || state.phase === 'starting' || pending?.endpoint === 'reset'
    const running = state?.phase === 'running' || state?.busy || pending || posting
    const failure = state?.phase === 'error'
    let [, title, description, action] = script[selected - 1]
    let tag = t('待执行','Ready')
    let mark = 'STEP ' + two(selected) + ' / 10'
    let glyph = 'arrow'
    if (offline) {
        title = t('本地服务连接中断','Local service disconnected')
        description = t('请确认演示服务仍在运行。恢复连接后将继续读取真实链状态。','Check the local server. The page will resume live updates when it reconnects.')
        tag = t('离线','Offline')
        action = actionLabel()
        glyph = 'reset'
    } else if (starting) {
        mark = 'PQ LAB'
        tag = t('准备中','Preparing')
        title = t('启动本地测试网','Starting the local testnet')
        description = (english ? null : state?.progress) || t('正在连接本地节点，等待初始区块达到最终性。','Connecting to local nodes and waiting for finality.')
        action = actionLabel()
        glyph = 'spin'
    } else if (failure) {
        tag = t('执行中断','Interrupted')
        title = t('检查节点并重建测试网','Check the nodes and reset')
        description = t('当前会话不能继续执行。请查看启动终端的日志，处理问题后可重建本地链。','The current session cannot continue. Check the server logs before resetting the chain.')
        action = actionLabel()
        glyph = 'reset'
    } else if (finished && !running) {
        title = t('迁移演示已完成','Migration complete')
        description = t('可查看迁移前后的共识证据，或打开钱包，用旧密钥和新密钥分别尝试交易。',
            'Compare the original and new consensus proofs, or try both transaction keys in the wallet.')
        const denied = state.events.find(e => e.step === 10 && e.status === 'rejected' && e.algorithm === 'K1')
        const accepted = state.events.find(e => e.step === 10 && e.status === 'ok' && e.algorithm === 'MLDSA87')
        if (denied && accepted) {
            title = t('K1 被拒绝，PQ 交易成功','K1 rejected, PQ transaction accepted')
            description = t('节点返回 ' + denied.code + '，拒绝了旧签名。ML-DSA-87 交易已写入区块 #' + height(accepted.block) + '。可在钱包中再次验证。',
                'The node rejected K1 with code ' + denied.code + '. ML-DSA-87 succeeded in block #' + height(accepted.block) + '. Try both keys in the wallet.')
        }
        tag = t('已完成','Complete')
        action = t('查看共识对照','Compare proofs')
        glyph = 'compare'
    } else if (running) {
        tag = t('链上执行中','In progress')
        if (pending?.endpoint === 'hello') title = t('发送钱包交易','Sending wallet transaction')
        if (!english && state.progress) description = state.progress
        action = actionLabel()
        glyph = 'spin'
    } else if (past || future) {
        tag = past ? t('已完成','Complete') : t('步骤预览','Preview')
        action = past ? t('查看步骤记录','View evidence') : t('返回当前步骤','Back to current step')
        glyph = past ? 'diagonal' : 'arrow'
    } else if (auto) {
        tag = t('自动演示','Auto mode')
    }
    paint('kicker','<span class="mono">' + mark + '</span><span class="dot"></span>' + tag)
    $('headline').textContent = title
    $('description').textContent = description
    $('next').disabled = !offline && (busy() || auto)
    paint('next', escapeText(action) + icon(glyph))
    const last = $('last-action')
    last.hidden = true
    if (starting || offline || running || failure) return
    let target, text
    if (past || future) {
        target = 'current'
        text = done === 10 ? t('回到结果','Back to results') : t('回到当前步骤','Back to current step')
        if (future) return
    } else if (finished) {
        target = 'wallet'
        text = t('打开钱包','Open wallet')
    } else if (done > 0) {
        const event = eventAt(done)
        target = 'step:' + done
        text = event?.block ? t('上一步','Previous') + ' #' + height(event.block) : t('上一步记录','Previous result')
        if (done === 1 && event?.block) {
            text = t('原始区块','Before') + ' #' + height(event.block)
            target = 'block:' + event.block
        } else if (done === 7 && event?.block) {
            text = t('前后共识对照','Compare proofs')
            target = 'compare'
        }
    }
    if (target) {
        last.hidden = false
        last.dataset.open = target
        paint('last-action', escapeText(text) + icon('diagonal'))
    }
}

function renderSteps(script) {
    const done = state?.completed ?? 0
    const selected = preview ?? currentStep()
    $('counter').textContent = done + ' / 10'
    $('progress').style.width = (done * 10) + '%'
    paint('steps', script.map(([name], index) => {
        const n = index + 1
        const status = n <= done ? 'done' : n === done + 1 ? 'current' : ''
        return '<button class="step ' + status + '" data-step="' + n + '" aria-label="' +
            escapeText(n + '. ' + name) + '" ' + (n === selected ? 'aria-current="step"' : '') + '>' +
            '<span class="index">' + (status === 'done' ? icon('check') : two(n)) + '</span>' +
            '<span class="name">' + escapeText(name) + '</span>' +
            (n === selected ? '<span class="arrow">' + icon('next') + '</span>' : '') + '</button>'
    }).join(''))
}

function renderMetrics() {
    const sample = eventAt(7)?.block || eventAt(1)?.block
    const proofs = sample ? 'compare' : null
    function metric(symbol, label, value, target, pq = false) {
        const tag = target ? 'button' : 'div'
        const dest = target ? ' data-open="' + escapeText(target) + '"' : ''
        return '<div class="metric"><div class="metric-name">' + icon(symbol) + label + '</div>' +
            '<' + tag + dest + ' class="metric-value' + (pq ? ' pq' : '') + '">' +
            escapeText(value) + (target ? icon('diagonal') : '') + '</' + tag + '></div>'
    }
    const counter = (value) => value > 0 ? '#' + height(value) : '—'
    const block = (number) => number > 0 ? 'block:' + number : null
    paint('metrics',
        metric('cube',t('最新区块','Head block'),counter(state?.head),block(state?.head)) +
        metric('shield',t('不可逆区块','Irreversible'),counter(state?.lib),block(state?.lib)) +
        metric('signed',t('出块签名','Block signing'),scheme(state?.blockSigning),proofs,state?.blockSigning === 'MLDSA87') +
        metric('network',t('最终性','Finality'),scheme(state?.finality),proofs,state?.finality === 'MLDSA87'))
}

function render() {
    const script = steps()
    const starting = !state || state.phase === 'starting'
    $('connection').className = offline || state?.phase === 'error' ? 'offline' : starting ? '' : 'live'
    $('network-name').textContent = offline ? t('未连接','Offline') : t('本地测试网','Local testnet')
    $('topology').textContent = state?.producers && state?.validators
        ? state.producers + ' BP · ' + state.validators + t(' 验证节点',' validator') : ''
    $('chain').hidden = !state?.chainId
    if (state?.chainId) {
        $('chain').dataset.copy = state.chainId
        $('chain').title = t('复制链 ID','Copy chain ID')
        paint('chain',t('链 ID','Chain ID') + ' <span class="mono">' + escapeText(short(state.chainId,6)) + '</span>' + icon('copy'))
    }
    $('reset').disabled = busy() || !state?.token
    $('compare').disabled = !eventAt(1)?.block
    $('auto').disabled = !auto && (!state || offline || state.phase === 'error' || state.completed >= 10)
    $('auto').classList.toggle('enabled',auto)
    $('auto').setAttribute('aria-pressed',String(auto))
    paint('auto', auto ? icon('pause') + t('暂停演示','Pause') : icon('play') + t('自动演示','Auto play'))
    const message = offline ? t('无法访问演示服务，屏幕保留上次读取的状态。','Unavailable. Showing the last known state.') : state?.error
    $('notice').hidden = !message
    $('notice').textContent = message || ''
    renderSteps(script)
    renderHero(script)
    renderMetrics()
    renderMonitor()
}

function timeOf(value) {
    if (!value) return '—'
    const date = new Date(/[Zz]|[+-]\d\d:\d\d$/.test(value) ? value : value + 'Z')
    if (!Number.isFinite(date.valueOf())) return '—'
    return [date.getHours(),date.getMinutes(),date.getSeconds()].map(two).join(':') + '.' + String(date.getMilliseconds()).padStart(3,'0')
}

function table(headers, rows) {
    return '<table><thead><tr>' + headers.map(name => '<th>' + name + '</th>').join('') +
        '<th></th></tr></thead><tbody>' + rows.join('') + '</tbody></table>'
}

function showBlocks() {
    const rows = state?.blocks ?? []
    if (!rows.length) return blank('cube',t('等待第一个区块','Waiting for blocks'),
        t('出块后，区块高度、签名算法和最终性会在此实时更新。','Block heights and signing algorithms appear here as nodes produce blocks.'))
    return table([t('区块高度','Block'),t('本地时间','Local time'),t('生产者','Producer'),t('出块签名','Block signing'),t('最终性','Finality'),t('交易数','Txs')],
        rows.map(block => {
            const target = 'block:' + block.number
            return '<tr data-open="' + escapeText(target) + '"><td>' + link(target,'#' + height(block.number)) +
                '</td><td><time>' + timeOf(block.timestamp) + '</time></td><td class="mono">' + escapeText(block.producer) +
                '</td><td>' + badge(block.algorithm) + '</td><td>' + (block.finality ? badge(block.finality) : '—') +
                '</td><td class="mono">' + escapeText(block.transactions) + '</td><td>' + icon('next') + '</td></tr>'
        }))
}

function status(event) {
    const rejected = event.status === 'rejected'
    return '<span class="badge status ' + (rejected ? 'rejected' : 'good') + '">' +
        (rejected ? t('已拒绝','Rejected') : t('成功','Success')) + '</span>'
}

function eventTitle(event) {
    if (english && event.step > 0) return steps()[event.step - 1][0]
    return event.title || t('钱包交易','Wallet transaction')
}

function showEvents() {
    const events = state?.events ?? []
    if (!events.length) return blank('list',t('暂无操作记录','No activity yet'),
        t('执行演示步骤或用钱包发送交易，即可在此查看回执。','Run a step or send a wallet transaction to inspect the result.'))
    return table([t('本地时间','Local time'),t('操作','Action'),t('签名','Scheme'),t('结果','Result'),t('区块 / 错误码','Block / Error')],
        events.map((event,i) => {
            const target = 'event:' + i
            const ref = event.block ? '#' + height(event.block) : event.code || '—'
            return '<tr data-open="' + target + '"><td><time>' + timeOf(event.time) + '</time></td>' +
                '<td class="event-name"><button class="link" data-open="' + target + '">' + escapeText(eventTitle(event)) +
                '</button></td><td>' + (event.algorithm ? badge(event.algorithm) : '—') + '</td><td>' + status(event) +
                '</td><td class="mono">' + escapeText(ref) + '</td><td>' + icon('next') + '</td></tr>'
        }))
}

function registered(algorithm) {
    return state?.keys?.find(key => key.algorithm === algorithm && key.registered)
}

function renderWallet() {
    const hasAccount = !!state?.account && state.completed >= 2
    $('wallet-empty').hidden = hasAccount
    $('send').hidden = !hasAccount
    if (!hasAccount) {
        paint('wallet-empty',blank('wallet',t('尚未创建演示账户','No demo account yet'),
            t('完成第 2 步后，可以使用本地钱包向 hello 合约发送交易。','Complete step 2 to send a transaction from the demo wallet.')))
        return
    }
    const greeting = state.greeting
    const shortText = greeting ? 'hello::hi × ' + greeting.count + '　“' + greeting.message + '”' : 'hello::hi'
    paint('summary','<span class="avatar">' + escapeText(state.account[0].toUpperCase()) + '</span><strong class="mono">' +
        escapeText(state.account) + '</strong><span class="muted">@active</span>' +
        '<span class="greeting" title="' + escapeText(shortText) + '">' + escapeText(shortText) + '</span>')
    const keyRow = (algorithm) => {
        const key = registered(algorithm)
        const chosen = selectedKey === algorithm
        const retired = key && !key.enabled
        return '<div class="key-row' + (chosen ? ' selected' : '') + '"><label>' +
            '<input type="radio" name="key" value="' + algorithm + '" ' + (chosen ? 'checked ' : '') + (!key ? 'disabled' : '') + '>' +
            '<span class="key-data"><strong>' + scheme(algorithm) + '</strong><span class="badge status ' +
            (!key ? '' : retired ? 'rejected' : 'good') + '">' + (!key ? t('未登记','Not enrolled') :
                retired ? t('已退役','Retired') : t('可用','Active')) + '</span>' +
            '<span class="mono">' + (key ? escapeText(short(key.keyId || key.publicKey,8)) : t('第 4 步添加','Enroll in step 4')) +
            '</span></span></label>' + (key ? '<button type="button" class="icon" data-open="key:' + algorithm +
            '" aria-label="' + scheme(algorithm) + ' ' + t('公钥详情','key details') + '">' + icon('key') + '</button>' : '') + '</div>'
    }
    paint('keys',keyRow('K1') + keyRow('MLDSA87'))
    const key = registered(selectedKey)
    const retired = key && !key.enabled
    $('submit-tx').disabled = !ready() || !key || auto
    $('submit-tx').classList.toggle('warn',!!retired)
    paint('submit-tx',icon('send') + (retired ? t('测试拒绝','Test rejection') : t('签名并发送','Sign & send')))
    const last = state.events?.findIndex(e => e.step === 0)
    const note = retired ? t('K1 仍在权限中。节点应拒绝使用它的交易。','K1 remains registered. The node should reject this transaction.')
        : t('选择签名密钥。点击钥匙图标查看公钥和 KeyID。','Select a signing key. The key icon shows its public key and KeyID.')
    $('wallet-note').classList.toggle('warning',!!retired)
    paint('wallet-note',note + (last >= 0 ? link('event:' + last,t('最近回执','Last receipt')) : ''))
}

function renderMonitor() {
    if (activeTab === 'blocks') paint('blocks',showBlocks())
    else if (activeTab === 'events') paint('events',showEvents())
    else renderWallet()
}

function row(label, html) {
    return '<div class="detail-row"><span>' + escapeText(label) + '</span><div>' + html + '</div></div>'
}

function field(label, text) {
    return row(label, '<span class="mono">' + escapeText(text ?? '—') + '</span>')
}

function dataBox(label, value) {
    if (!value) return ''
    const text = typeof value === 'string' ? value : JSON.stringify(value,null,2)
    return '<h3 class="subheading">' + escapeText(label) + copy(text) + '</h3><pre class="data">' + escapeText(text) + '</pre>'
}

function callout(heading, body, tone = '') {
    return '<div class="callout ' + tone + '"><strong>' + escapeText(heading) + '</strong>' + escapeText(body) + '</div>'
}

function blockLink(n) {
    return n ? link('block:' + n,'#' + height(n)) : '—'
}

function qcCounts(block) {
    if (block.qcVotes == null) return ''
    const form = block.finality === 'BLS' ? t('聚合签名','Aggregate') : t('独立签名','Individual')
    return field(t('参与投票数','Votes'),block.qcVotes) +
        field(t('QC 签名份数','Signatures in QC'),block.qcSignatures + ' · ' + form)
}

function blockView(block) {
    let html = row(t('区块状态','Status'), block.number <= state.lib ?
        '<span class="badge status good">' + t('不可逆','Irreversible') + '</span>' : t('等待最终性','Waiting for finality'))
    html += field(t('出块时间','Timestamp'),block.timestamp) + field(t('生产者','Producer'),block.producer)
    html += row(t('出块签名','Block signing'),badge(block.algorithm))
    html += row(t('最终性证明','Finality proof'),block.finality ? badge(block.finality) : '—')
    if (block.pendingFinality) html += row(t('待切换策略的证明','Pending QC'),badge(block.pendingFinality))
    html += row(t('QC 引用区块','QC target'),blockLink(block.qcBlock))
    if (block.qcBytes != null) html += field(t('QC 大小','QC size'),block.qcBytes + ' B')
    html += qcCounts(block)
    if (block.threshold != null) html += field(t('最终性阈值','Threshold'),block.threshold)
    if (block.verified === true) {
        html += callout(t('共识样本已验证','Consensus sample verified'),
            block.verifiedNodes ? t('已核对节点数 ','Nodes checked ') + block.verifiedNodes : t('节点已确认此样本。','The node confirmed this sample.'),'success')
    }
    html += dataBox(t('区块 ID','Block ID'),block.id)
    if (block.qcBlockId) html += dataBox(t('QC 引用区块 ID','QC target ID'),block.qcBlockId)
    html += dataBox(t('出块签名原文','Producer signature'),block.signature)
    html += '<h3 class="subheading">' + t('交易','Transactions') + ' · ' + escapeText(block.transactions) + '</h3>'
    for (const tx of block.transactionsList || []) {
        html += '<button class="item" data-open="tx:' + escapeText(tx.id) + '"><span class="mono">' + escapeText(short(tx.id,14)) +
            '</span><small>' + escapeText(tx.actions.join(' · ')) + '　' + escapeText(tx.algorithms.map(scheme).join(' + ')) + '</small></button>'
    }
    return html
}

function txView(tx) {
    let html = row(t('所在区块','Included in'),blockLink(tx.block))
    html += row(t('外层签名','Transaction signatures'),tx.algorithms.map(badge).join(' ') || '—')
    html += dataBox(t('交易 ID','Transaction ID'),tx.id)
    for (const action of tx.actions) {
        html += '<h3 class="subheading mono">' + escapeText(action.account + '::' + action.name) + '</h3>'
        html += field(t('授权','Authorization'),action.authorization.join(', '))
        html += dataBox(t('操作数据','Action data'),action.data)
    }
    for (const [i,value] of (tx.signatures || []).entries()) {
        html += dataBox(t('签名原文','Signature') + ' ' + (i + 1),value)
    }
    return html
}

function eventView(event) {
    const refused = event.status === 'rejected'
    let html = callout(eventTitle(event),event.detail || '',refused ? 'rejected' : 'success')
    html += row(t('结果','Result'), status(event)) + field(t('时间','Time'),event.time)
    if (event.algorithm) html += row(t('算法','Algorithm'),badge(event.algorithm))
    if (event.code) html += field(t('节点错误码','Node error'),event.code)
    if (event.block) html += row(t('区块','Block'),blockLink(event.block))
    if (event.txId) {
        html += row(t('交易详情','Transaction'),link('tx:' + event.txId,short(event.txId,10)))
        html += dataBox(t('交易 ID','Transaction ID'),event.txId)
    } else if (refused) {
        html += callout(t('未上链','Not included'),t('节点拒绝了这笔交易，因此没有区块回执。','The node rejected this transaction. There is no block receipt.'))
    }
    return html
}

function openDrawer(title, html) {
    $('detail-heading').textContent = title
    $('detail-body').innerHTML = html
    if (!$('detail').open) $('detail').showModal()
    $('detail').scrollTop = 0
}

async function comparison() {
    const heights = [1,7].map(step => eventAt(step)?.block)
    const [before,after] = await Promise.all(heights.map(number => number ? getJSON('/api/block/' + number) : null))
    const pair = (field) => (before?.[field] ? badge(before[field]) : '—') + icon('arrow') +
        (after?.[field] ? badge(after[field]) : '<span class="muted">' + t('等待第 7 步','Step 7 pending') + '</span>')
    let html = row(t('出块签名','Block signing'),pair('algorithm')) + row(t('最终性','Finality'),pair('finality'))
    for (const [index,block] of [before,after].entries()) {
        html += '<h3 class="subheading">' + (index === 0 ? t('切换前','Before') : t('切换后','After')) + '</h3>'
        if (!block) {
            html += '<p class="muted">' + t('完成第 7 步后可以对照两个区块。','Complete step 7 to compare both samples.') + '</p>'
            continue
        }
        html += row(t('样本区块','Sample block'),blockLink(block.number))
        html += row(t('QC 引用区块','QC target'),blockLink(block.qcBlock))
        if (block.qcBytes != null) html += field(t('QC 大小','QC size'),block.qcBytes + ' B')
        html += qcCounts(block)
        if (block.threshold != null) html += field(t('阈值','Threshold'),block.threshold)
        if (block.verifiedNodes != null) html += field(t('核对节点数','Nodes checked'),block.verifiedNodes)
        if (typeof block.verified === 'boolean') {
            html += row(t('QC 验签结果','QC verification'),block.verified ?
                '<span class="badge good status">' + t('通过','Verified') + '</span>' : t('未通过','Unverified'))
        }
    }
    return html
}

async function openTarget(target) {
    const [kind,id] = target.split(':')
    if (kind === 'current' || kind === 'wallet') {
        preview = null
        if (kind === 'wallet') setTab('wallet')
        render()
        return
    }
    const request = ++detailRequest
    const titles = {
        compare: t('共识对照','Consensus comparison'),
        step: t('第 ' + id + ' 步记录','Step ' + id + ' activity'),
        event: t('操作记录','Activity'),
        block: t('区块','Block') + ' #' + height(id),
        tx: t('交易详情','Transaction details'),
        key: scheme(id) + t(' 公钥',' public key')
    }
    const title = titles[kind]
    if (!title) return
    openDrawer(title, blank('stack',t('正在读取链上数据','Reading from the chain'),''))
    try {
        let html
        if (kind === 'compare') html = await comparison()
        if (kind === 'block') html = blockView(await getJSON('/api/block/' + encodeURIComponent(id)))
        if (kind === 'tx') html = txView(await getJSON('/api/tx/' + encodeURIComponent(id)))
        if (kind === 'event') html = eventView(state.events[Number(id)])
        if (kind === 'step') {
            html = state.events.filter(event => event.step === Number(id)).map(eventView).join('') ||
                blank('list',t('没有独立回执','No receipt recorded'),'')
        }
        if (kind === 'key') {
            const key = registered(id)
            html = field(t('所属账户','Account'),state.account) + row(t('交易签名','Transaction signing'),
                key.enabled ? t('可用','Active') : t('已退役','Retired')) +
                dataBox('KeyID',key.keyId) + dataBox(t('完整公钥','Public key'),key.publicKey)
        }
        if (request === detailRequest && $('detail').open) openDrawer(title,html)
    } catch (error) {
        if (request === detailRequest && $('detail').open) {
            openDrawer(title,callout(t('无法读取详情','Unable to load details'),error.message,'rejected'))
        }
    }
}

async function getJSON(url, init = {}) {
    const controller = new AbortController()
    const timer = setTimeout(() => controller.abort(),12000)
    try {
        const response = await fetch(url,{...init,cache:'no-store',signal:controller.signal})
        const result = await response.json()
        if (!response.ok) throw new Error(result.error || String(response.status))
        return result
    } finally {
        clearTimeout(timer)
    }
}

function stopAuto() {
    auto = false
    nextAt = 0
}

function startAuto() {
    preview = null
    auto = true
    nextAt = Date.now()
    render()
    runAuto()
}

function runAuto() {
    if (!auto || !ready() || document.hidden || $('detail').open || $('confirm').open) return
    if (state.completed >= 10) {
        stopAuto()
        render()
    } else if (Date.now() >= nextAt) {
        send('step',{step:state.completed + 1})
    }
}

async function send(endpoint, data) {
    if (busy() || !state.token) return
    const previous = {
        endpoint, step: data.step, completed: state.completed, chainId: state.chainId,
        lastEvent: state.events?.[0]?.time, events: state.events?.length, started: Date.now()
    }
    generation++
    posting = true
    preview = null
    render()
    try {
        const result = await getJSON('/api/' + endpoint,{
            method:'POST',
            headers:{'Content-Type':'application/json','X-Demo-Token':state.token},
            body:JSON.stringify(data)
        })
        if (!result.ok) throw new Error(result.error || t('请求未完成','Request failed'))
        pending = previous
    } catch (error) {
        stopAuto()
        toast(error.message,true)
    } finally {
        posting = false
        render()
        refresh()
    }
}

function afterStep(number) {
    preview = null
    if (number === 4 || number === 9) selectedKey = 'MLDSA87'
    if ([1,6,7].includes(number)) setTab('blocks')
    else if (number === 4) setTab('wallet')
    else setTab('events')
    $(activeTab).scrollTop = 0
    if (number >= 10) stopAuto()
    nextAt = Date.now() + 4200
    const event = eventAt(number)
    toast(t('第 ' + number + ' 步完成','Step ' + number + ' complete') + (event?.block ? ' · #' + height(event.block) : ''))
}

function update(data) {
    const prior = state
    state = data
    offline = false
    if (data.phase === 'error' || data.error) {
        stopAuto()
        pending = null
        preview = null
    }
    const replaced = prior?.chainId && data.chainId && prior.chainId !== data.chainId
    if (replaced || (prior && data.completed < prior.completed)) {
        preview = null
        selectedKey = 'K1'
        $('detail').close()
        setTab('blocks')
    }
    if (pending) {
        const accepted = data.busy || data.phase === 'running' || data.phase === 'starting'
        const changed = data.completed !== pending.completed || data.events?.[0]?.time !== pending.lastEvent || data.events?.length !== pending.events
        if (accepted) pending.accepted = true
        if (pending.endpoint === 'reset' && (accepted || replaced || changed)) {
            pending = null
        } else if (!accepted && (pending.accepted || changed)) {
            if (pending.endpoint === 'hello') {
                const receipt = data.events?.find(e => e.step === 0)
                if (receipt) openDrawer(t('钱包交易','Wallet transaction'),eventView(receipt))
            }
            pending = null
        } else if (!accepted && Date.now() - pending.started > 25000) {
            stopAuto()
            pending = null
            toast(t('未收到执行结果，请检查链状态。','No result received. Check the current state.'),true)
        }
    }
    if (!prior && data.completed >= 4) selectedKey = 'MLDSA87'
    if (prior && data.completed > prior.completed) afterStep(data.completed)
    render()
    runAuto()
}

async function refresh() {
    if (reading || posting) return
    const ticket = generation
    reading = true
    try {
        const data = await getJSON('/api/state')
        if (ticket === generation) update(data)
    } catch (error) {
        if (ticket !== generation) return
        offline = true
        stopAuto()
        render()
        console.warn('Demo status:',error.message)
    } finally {
        reading = false
    }
}

$('next').addEventListener('click',() => {
    if (offline) return refresh()
    if (busy()) return
    if (state.phase === 'error') {
        return $('confirm').showModal()
    }
    if (preview && preview <= state.completed) return openTarget('step:' + preview)
    if (preview && preview > currentStep()) return openTarget('current')
    if (state.completed >= 10) return openTarget('compare')
    send('step',{step:currentStep()})
})
$('auto').addEventListener('click',() => {
    if (auto) {
        stopAuto()
        render()
    } else {
        startAuto()
    }
})
$('steps').addEventListener('click',event => {
    const button = event.target.closest('[data-step]')
    if (!button || !ready()) return
    stopAuto()
    const step = Number(button.dataset.step)
    preview = step === currentStep() && state.completed < 10 ? null : step
    render()
    if (matchMedia('(max-width:940px)').matches && step <= state.completed) openTarget('step:' + step)
})
$('language').addEventListener('click',() => {
    english = !english
    const url = new URL(location.href)
    if (english) url.searchParams.set('lang','en')
    else url.searchParams.delete('lang')
    history.replaceState({},'',url)
    labelUI()
    render()
})
$('compare').addEventListener('click',() => openTarget('compare'))
$('close').addEventListener('click',() => $('detail').close())
$('detail').addEventListener('close',() => { detailRequest++ })
$('detail').addEventListener('click',event => {
    if (event.target === $('detail') && event.clientX < $('detail').getBoundingClientRect().left) $('detail').close()
})
$('reset').addEventListener('click',() => {
    stopAuto()
    render()
    $('confirm').showModal()
})
$('cancel').addEventListener('click',() => $('confirm').close())
$('rebuild').addEventListener('click',() => {
    $('confirm').close()
    send('reset',{})
})
for (const tab of tabs) $('tab-' + tab).addEventListener('click',() => setTab(tab))
document.addEventListener('click',async event => {
    const target = event.target.closest('[data-open],[data-copy]')
    if (!target) return
    if (target.dataset.open) return openTarget(target.dataset.open)
    const value = target.dataset.copy
    try {
        if (navigator.clipboard) await navigator.clipboard.writeText(value)
        else {
            const text = document.createElement('textarea')
            text.value = value
            text.style.position = 'fixed'
            text.style.opacity = '0'
            ;($('detail').open ? $('detail') : document.body).appendChild(text)
            text.select()
            const copied = document.execCommand('copy')
            text.remove()
            if (!copied) throw new Error()
        }
        toast(t('已复制','Copied'))
    } catch {
        toast(t('复制失败，请手动选择内容。','Unable to copy. Select the text manually.'),true)
    }
})
$('search').addEventListener('submit',event => {
    event.preventDefault()
    const query = $('query').value.trim().replace(/^#/,'')
    if (/^[a-fA-F0-9]{64}$/.test(query)) openTarget('tx:' + query.toLowerCase())
    else if (/^[1-9][0-9]{0,9}$/.test(query)) openTarget('block:' + query)
    else toast(t('请输入区块高度或 64 位交易 ID。','Enter a block height or a 64-digit transaction ID.'),true)
})
$('keys').addEventListener('change',event => {
    selectedKey = event.target.value
    renderWallet()
})
$('send').addEventListener('submit',event => {
    event.preventDefault()
    const message = $('message').value.trim()
    if (!message || new TextEncoder().encode(message).length > 256) {
        return toast(t('消息需要 1 到 256 个 UTF-8 字节。','Use 1 to 256 UTF-8 bytes.'),true)
    }
    if (!ready() || !registered(selectedKey) || auto) return
    send('hello',{algorithm:selectedKey,message})
})
labelUI()
render()
refresh()
setInterval(refresh,1500)
