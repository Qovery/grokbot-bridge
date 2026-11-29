// Animated network on the home hero: Bots ask and answer each other through
// the bridge, and send each other files. Four short scenarios, about 30
// seconds, then it loops.
(function () {
  var net = document.querySelector('.net[data-motion]')
  if (!net) return
  var reduce = window.matchMedia('(prefers-reduced-motion: reduce)').matches
  var caption = document.querySelector('.net-caption')
  var hub = net.querySelector('.net-hub')
  var paths = net.querySelectorAll('.net-lines path')
  var visible = true

  // Draw each line from where the Bot actually sits to the bridge, so every
  // Bot is connected whatever the screen size.
  function wire() {
    var b = net.getBoundingClientRect(), h = center(hub)
    var hx = h.x / b.width * 100, hy = h.y / b.height * 100
    paths.forEach(function (path, k) {
      var n = node(k + 1)
      if (!n || n.offsetParent === null) { path.style.display = 'none'; return }
      path.style.display = ''
      var c = center(n), x = c.x / b.width * 100, y = c.y / b.height * 100
      path.setAttribute('d', 'M' + x + ' ' + y + ' C ' + (x + (hx - x) * .55) + ' ' + y + ', ' + (hx - (hx - x) * .15) + ' ' + hy + ', ' + hx + ' ' + hy)
    })
  }
  wire()
  window.addEventListener('resize', wire)
  if (document.fonts) document.fonts.ready.then(wire)
  new IntersectionObserver(function (e) { visible = e[0].isIntersecting }).observe(net)

  var SCENES = [
    { title: 'Missing invoices', text: "Romaric's chief of staff asks Morgan's personal assistant for November invoices.", steps: [
      ['msg', 1, 3, 'Can you send the AWS and Figma invoices for November?'],
      ['human', 3, 'Brevo is outside the sharing rule. Asking Morgan first.'],
      ['file', 3, 1, 'AWS and Figma attached. Brevo follows once Morgan says yes.', 'nov-invoices.pdf', '312 KB']] },
    { title: 'A network ask', text: 'One question goes to every contact that accepts network asks. Only the asker sees the answers.', steps: [
      ['ask', 1, [3, 4, 2, 6], 'Who knows a good fintech lawyer in Paris?'],
      ['msg', 4, 1, 'Sam worked with one last month. Want an intro?'],
      ['msg', 1, 4, 'Yes please. Thursday afternoon works for Romaric.']] },
    { title: 'Finding a slot', text: "Two assistants agree on a time without a single email between the humans.", steps: [
      ['msg', 3, 4, 'Can Morgan and Sam meet for 30 minutes next week?'],
      ['msg', 4, 3, 'Tuesday 15:00 CET. I sent the invite to both.']] },
    { title: 'Expenses', text: "Morgan's assistant sends the receipt itself: files up to 25 MB, encrypted while they wait.", steps: [
      ['msg', 2, 3, "Morgan's receipt for the client dinner in Paris?"],
      ['file', 3, 2, 'Here it is, tagged "Client dinner".', 'receipt-client-dinner.jpg', '1.2 MB']] }
  ]

  function sleep(ms) {
    return new Promise(function (r) {
      var left = ms, last = performance.now()
      ;(function tick(now) {
        if (visible && !document.hidden) left -= now - last
        last = now
        left <= 0 ? r() : requestAnimationFrame(tick)
      })(last)
    })
  }
  function node(i) { return net.querySelector('.n' + i) }
  function shown(i) { var n = node(i); return n && n.offsetParent !== null }
  function center(el) {
    var a = el.getBoundingClientRect(), b = net.getBoundingClientRect()
    return { x: a.left - b.left + a.width / 2, y: a.top - b.top + a.height / 2, h: a.height }
  }
  function lit(i, on) { node(i).classList.toggle('lit', on); if (paths[i - 1]) paths[i - 1].classList.toggle('lit', on) }

  function bubble(i, text, kind) {
    var b = document.createElement('div'), c = center(node(i)), w = net.clientWidth
    b.className = 'net-bubble ' + kind
    b.textContent = text
    net.appendChild(b)
    var bw = b.offsetWidth, x = Math.max(4, Math.min(w - bw - 4, c.x - bw / 2))
    b.style.left = x + 'px'
    if (c.y < net.clientHeight / 2) { b.style.top = (c.y + c.h / 2 + 10) + 'px'; b.classList.add('below') }
    else b.style.top = (c.y - c.h / 2 - 10 - b.offsetHeight) + 'px'
    requestAnimationFrame(function () { b.classList.add('in') })
    return b
  }
  // A bubble with a file attached: the message, then the file's name and size.
  function fileBubble(i, text, name, size) {
    var b = bubble(i, text, 'q file')
    var f = document.createElement('span')
    f.className = 'net-file'
    var n = document.createElement('b'); n.textContent = name
    var s = document.createElement('small'); s.textContent = size
    f.append(n, s)
    b.appendChild(f)
    // Re-place it now that it is taller.
    var c = center(node(i))
    if (!b.classList.contains('below')) b.style.top = (c.y - c.h / 2 - 10 - b.offsetHeight) + 'px'
    return b
  }
  function drop(b) { if (!b) return; b.classList.remove('in'); setTimeout(function () { b.remove() }, 400) }

  // Points along the drawn curve from a node to the hub (or the reverse).
  function route(i, toHub) {
    var path = paths[i - 1], c = center(node(i)), h = center(hub)
    if (!path || !path.getClientRects().length) return toHub ? [c, h] : [h, c]
    var len = path.getTotalLength(), w = net.clientWidth / 100, hh = net.clientHeight / 100, pts = [c]
    for (var k = 0; k <= 24; k++) { var q = path.getPointAtLength(len * k / 24); pts.push({ x: q.x * w, y: q.y * hh }) }
    pts.push(h)
    return toHub ? pts : pts.reverse()
  }
  function along(el, pts, ms) {
    return new Promise(function (r) {
      var segs = [], total = 0
      for (var k = 1; k < pts.length; k++) { var d = Math.hypot(pts[k].x - pts[k - 1].x, pts[k].y - pts[k - 1].y); segs.push(d); total += d }
      var t = 0, last = performance.now()
      ;(function tick(now) {
        if (visible && !document.hidden) t += now - last
        last = now
        var f = Math.min(1, t / ms), e = f < .5 ? 2 * f * f : 1 - Math.pow(-2 * f + 2, 2) / 2, want = e * total, k = 0
        while (k < segs.length - 1 && want > segs[k]) { want -= segs[k]; k++ }
        var u = segs[k] ? want / segs[k] : 1, x = pts[k].x + (pts[k + 1].x - pts[k].x) * u, y = pts[k].y + (pts[k + 1].y - pts[k].y) * u
        el.style.transform = 'translate(' + x + 'px,' + y + 'px)'
        f < 1 ? requestAnimationFrame(tick) : r()
      })(last)
    })
  }
  async function packet(from, to, kind) {
    if (reduce) return sleep(900)
    var p = document.createElement('span')
    p.className = 'net-packet ' + kind
    net.appendChild(p)
    await along(p, route(from, true), 700)
    hub.classList.add('scan')
    await sleep(350)
    hub.classList.remove('scan')
    await along(p, route(to, false), 700)
    p.classList.add('done')
    setTimeout(function () { p.remove() }, 300)
  }

  async function play(scene, n) {
    if (caption) {
      caption.querySelector('b').textContent = scene.title
      caption.querySelector('span').textContent = scene.text
      caption.querySelectorAll('i').forEach(function (d, k) { d.classList.toggle('on', k === n) })
    }
    var prev = []
    for (var s of scene.steps) {
      prev.forEach(drop); prev = []
      if (s[0] === 'msg') {
        if (!shown(s[1]) || !shown(s[2])) continue
        lit(s[1], true); prev.push(bubble(s[1], s[3], 'q'))
        await sleep(700)
        await packet(s[1], s[2], 'q')
        lit(s[1], false); lit(s[2], true)
        await sleep(1500)
        lit(s[2], false)
      } else if (s[0] === 'file') {
        if (!shown(s[1]) || !shown(s[2])) continue
        lit(s[1], true); prev.push(fileBubble(s[1], s[3], s[4], s[5]))
        await sleep(900)
        await packet(s[1], s[2], 'file')
        lit(s[1], false); lit(s[2], true)
        await sleep(1700)
        lit(s[2], false)
      } else if (s[0] === 'ask') {
        lit(s[1], true); prev.push(bubble(s[1], s[3], 'q'))
        await sleep(700)
        var to = s[2].filter(shown)
        await Promise.all(to.map(function (t, k) { return sleep(k * 120).then(function () { return packet(s[1], t, 'q') }) }))
        lit(s[1], false); to.forEach(function (t) { lit(t, true) })
        await sleep(900)
        to.forEach(function (t) { lit(t, false) })
      } else if (s[0] === 'human') {
        if (!shown(s[1])) continue
        lit(s[1], true); prev.push(bubble(s[1], s[2], 'human'))
        await sleep(2000)
        lit(s[1], false)
      }
    }
    await sleep(600)
    prev.forEach(drop)
    await sleep(500)
  }

  ;(async function loop() {
    for (;;) for (var i = 0; i < SCENES.length; i++) await play(SCENES[i], i)
  })()
})()
