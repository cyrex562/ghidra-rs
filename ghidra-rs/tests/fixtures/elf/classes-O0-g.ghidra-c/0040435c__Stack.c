
/* DWARF original prototype: void ~Stack(Stack<long_long_int> * this) */

void __thiscall Stack<long_long_int>::~Stack(Stack<long_long_int> *this)

{
  Stack<long_long_int> *this_local;
  
  if (this->data_ != (longlong *)0x0) {
    operator_delete__(this->data_);
  }
  return;
}

