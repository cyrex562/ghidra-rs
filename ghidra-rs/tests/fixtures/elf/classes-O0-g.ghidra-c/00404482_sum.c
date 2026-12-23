
/* DWARF original prototype: int sum(Stack<int> * this) */

int __thiscall Stack<int>::sum(Stack<int> *this)

{
  Stack<int> *this_local;
  int s;
  int i;
  
  s = 0;
  for (i = 0; i < this->len_; i = i + 1) {
    s = s + this->data_[i];
  }
  return s;
}

