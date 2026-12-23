
/* DWARF original prototype: void Stack(Stack<long_long_int> * this, int capacity) */

void __thiscall Stack<long_long_int>::Stack(Stack<long_long_int> *this,int capacity)

{
  ulong uVar1;
  longlong *plVar2;
  int capacity_local;
  Stack<long_long_int> *this_local;
  
  if ((ulong)(long)capacity < 0x1000000000000000) {
    uVar1 = (long)capacity << 3;
  }
  else {
    uVar1 = __cxa_throw_bad_array_new_length();
  }
  plVar2 = operator_new__(uVar1);
  this->data_ = plVar2;
  this->cap_ = capacity;
  this->len_ = 0;
  return;
}

