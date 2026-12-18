// TOCTOU 别名 FN 样例（本规则只抓直读形态）。
// 预期：三个用例全部**不产生候选**（FN by design）——
//   FN1 变量重存：检查与使用之间实参经变量中转；
//   FN2 属性路径：检查与使用分别写 obj.path 与局部变量；
//   FN3 跨函数：检查在 helperA、使用在 helperB（窗口不在同函数内）。
// 修改 race window 匹配逻辑时必须保持本样例零命中（别名解析不在能力边界内，
// 若未来引入需要同步升级本样例为正例集并重评误报面）。

const fs = require("fs");

// FN1: 变量重存（aliasing）
function fn1(p) {
  if (fs.existsSync(p)) {
    const q = p;
    return fs.readFileSync(q, "utf8");
  }
  return null;
}

// FN2: 属性路径 vs 局部变量
function fn2(obj) {
  if (fs.existsSync(obj.path)) {
    const p = obj.path;
    return fs.openSync(p, "r");
  }
  return null;
}

// FN3: 跨函数窗口
function helperA(p) {
  return fs.existsSync(p);
}
function helperB(p) {
  if (helperA(p)) {
    return fs.readFileSync(p, "utf8");
  }
  return null;
}
