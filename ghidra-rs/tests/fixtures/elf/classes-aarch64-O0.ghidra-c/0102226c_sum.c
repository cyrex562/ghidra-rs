
/* Stack<int>::sum() const */

int __thiscall Stack<int>::sum(Stack<int> *this)

{
  int local_10;
  int local_c;
  
  local_c = 0;
  for (local_10 = 0; local_10 < *(int *)(this + 0xc); local_10 = local_10 + 1) {
    local_c = local_c + *(int *)(*(long *)this + (long)local_10 * 4);
  }
  return local_c;
}

