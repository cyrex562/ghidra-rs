
/* DWARF original prototype: void ~Stack(Stack<int> * this) */

void __thiscall Stack<int>::~Stack(Stack<int> *this)

{
  Stack<int> *this_local;
  
  if (this->data_ != (int *)0x0) {
    operator_delete__(this->data_);
  }
  return;
}

