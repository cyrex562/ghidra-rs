
/* Stack<long long>::~Stack() */

void __thiscall Stack<long_long>::~Stack(Stack<long_long> *this)

{
  if (*(long *)this != 0) {
    operator_delete__(*(void **)this);
  }
  return;
}

