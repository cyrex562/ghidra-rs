
/* Stack<int>::~Stack() */

void __thiscall Stack<int>::~Stack(Stack<int> *this)

{
  if (*(long *)this != 0) {
    operator_delete__(*(void **)this);
  }
  return;
}

