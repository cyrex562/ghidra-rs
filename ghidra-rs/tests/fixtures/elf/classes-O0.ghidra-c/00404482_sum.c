
/* Stack<int>::sum() const */

int __thiscall Stack<int>::sum(Stack<int> *this)

{
  int local_10;
  int local_c;
  
  local_10 = 0;
  for (local_c = 0; local_c < *(int *)(this + 0xc); local_c = local_c + 1) {
    local_10 = local_10 + *(int *)(*(long *)this + (long)local_c * 4);
  }
  return local_10;
}

