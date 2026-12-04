
/* Stack<int>::pop() */

undefined4 __thiscall Stack<int>::pop(Stack<int> *this)

{
  undefined4 uVar1;
  
  if (*(int *)(this + 0xc) < 1) {
    uVar1 = 0;
  }
  else {
    *(int *)(this + 0xc) = *(int *)(this + 0xc) + -1;
    uVar1 = *(undefined4 *)((long)*(int *)(this + 0xc) * 4 + *(long *)this);
  }
  return uVar1;
}

