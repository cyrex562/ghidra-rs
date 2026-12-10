
/* Stack<int>::pop() */

undefined4 __thiscall Stack<int>::pop(Stack<int> *this)

{
  int iVar1;
  undefined4 local_14;
  
  if (*(int *)(this + 0xc) < 1) {
    local_14 = 0;
  }
  else {
    iVar1 = *(int *)(this + 0xc);
    *(int *)(this + 0xc) = iVar1 + -1;
    local_14 = *(undefined4 *)(*(long *)this + (long)(iVar1 + -1) * 4);
  }
  return local_14;
}

