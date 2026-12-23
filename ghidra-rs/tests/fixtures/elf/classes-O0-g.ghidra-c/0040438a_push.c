
/* DWARF original prototype: bool push(Stack<int> * this, int v) */

bool __thiscall Stack<int>::push(Stack<int> *this,int v)

{
  int iVar1;
  bool bVar2;
  int v_local;
  Stack<int> *this_local;
  
  bVar2 = this->len_ != this->cap_;
  if (bVar2) {
    iVar1 = this->len_;
    this->len_ = iVar1 + 1;
    this->data_[iVar1] = v;
  }
  return bVar2;
}

