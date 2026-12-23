
/* DWARF original prototype: int pop(Stack<int> * this) */

int __thiscall Stack<int>::pop(Stack<int> *this)

{
  int iVar1;
  Stack<int> *this_local;
  
  if (this->len_ < 1) {
    iVar1 = 0;
  }
  else {
    this->len_ = this->len_ + -1;
    iVar1 = this->data_[this->len_];
  }
  return iVar1;
}

