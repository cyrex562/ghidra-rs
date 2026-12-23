
/* DWARF original prototype: bool push(Stack<long_long_int> * this, longlong v) */

bool __thiscall Stack<long_long_int>::push(Stack<long_long_int> *this,longlong v)

{
  int iVar1;
  bool bVar2;
  longlong v_local;
  Stack<long_long_int> *this_local;
  
  bVar2 = this->len_ != this->cap_;
  if (bVar2) {
    iVar1 = this->len_;
    this->len_ = iVar1 + 1;
    this->data_[iVar1] = v;
  }
  return bVar2;
}

