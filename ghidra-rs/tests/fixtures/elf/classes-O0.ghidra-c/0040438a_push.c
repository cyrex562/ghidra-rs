
/* Stack<int>::push(int) */

bool __thiscall Stack<int>::push(Stack<int> *this,int param_1)

{
  int iVar1;
  int iVar2;
  int iVar3;
  
  iVar1 = *(int *)(this + 0xc);
  iVar2 = *(int *)(this + 8);
  if (iVar1 != iVar2) {
    iVar3 = *(int *)(this + 0xc);
    *(int *)(this + 0xc) = iVar3 + 1;
    *(int *)((long)iVar3 * 4 + *(long *)this) = param_1;
  }
  return iVar1 != iVar2;
}

