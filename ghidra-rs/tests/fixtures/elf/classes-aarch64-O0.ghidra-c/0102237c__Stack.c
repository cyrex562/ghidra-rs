
/* Stack<long long>::~Stack() */

void __thiscall Stack<long_long>::~Stack(Stack<long_long> *this)

{
  if (*(void **)this != (void *)0x0) {
    operator_delete__(*(void **)this);
  }
  return;
}

