const apiKey = "sk-demo1234567890abcdefghijklmno";

function renderComment(comment) {
  const box = document.getElementById("comments");
  box.innerHTML = comment;
}

function findUser(db, userId) {
  return db.query(`SELECT * FROM users WHERE id = ${userId}`);
}

function runCalculation(expr) {
  return eval(expr);
}
