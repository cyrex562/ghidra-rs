
/* Stack<int>::~Stack() */

void __thiscall Stack<int>::~Stack(Stack<int> *this)

{
  if (*(void **)this != (void *)0x0) {
    operator_delete__(*(void **)this);
  }
  return;
}

