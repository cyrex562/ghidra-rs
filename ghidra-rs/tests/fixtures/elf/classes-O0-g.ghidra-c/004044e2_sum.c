
/* DWARF original prototype: longlong sum(Stack<long_long_int> * this) */

longlong __thiscall Stack<long_long_int>::sum(Stack<long_long_int> *this)

{
  Stack<long_long_int> *this_local;
  int i;
  longlong s;
  
  s = 0;
  for (i = 0; i < this->len_; i = i + 1) {
    s = s + this->data_[i];
  }
  return s;
}

