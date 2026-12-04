
/* Stack<long long>::sum() const */

long __thiscall Stack<long_long>::sum(Stack<long_long> *this)

{
  int local_14;
  long local_10;
  
  local_10 = 0;
  for (local_14 = 0; local_14 < *(int *)(this + 0xc); local_14 = local_14 + 1) {
    local_10 = local_10 + *(long *)(*(long *)this + (long)local_14 * 8);
  }
  return local_10;
}

