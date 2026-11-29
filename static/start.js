// Copy buttons on the Get started page.
document.querySelectorAll('[data-copy]').forEach(function (btn) {
  btn.addEventListener('click', function () {
    var text = document.getElementById(btn.getAttribute('data-copy')).textContent
    var done = function () {
      var label = btn.textContent
      btn.textContent = 'Copied'
      setTimeout(function () { btn.textContent = label }, 1600)
    }
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(done, function () {})
    } else {
      var t = document.createElement('textarea')
      t.value = text
      document.body.appendChild(t)
      t.select()
      document.execCommand('copy')
      t.remove()
      done()
    }
  })
})
