
/* DWARF original prototype: void Stack(Stack<int> * this, int capacity) */

void __thiscall Stack<int>::Stack(Stack<int> *this,int capacity)

{
  ulong uVar1;
  int *piVar2;
  int capacity_local;
  Stack<int> *this_local;
  
  if ((ulong)(long)capacity < 0x1fffffffffffffff) {
    uVar1 = (long)capacity << 2;
  }
  else {
    uVar1 = __cxa_throw_bad_array_new_length();
  }
  piVar2 = operator_new__(uVar1);
  this->data_ = piVar2;
  this->cap_ = capacity;
  this->len_ = 0;
  return;
}

