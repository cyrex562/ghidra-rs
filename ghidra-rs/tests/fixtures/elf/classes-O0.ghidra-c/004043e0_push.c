
/* Stack<long long>::push(long long) */

bool __thiscall Stack<long_long>::push(Stack<long_long> *this,longlong param_1)

{
  int iVar1;
  int iVar2;
  int iVar3;
  
  iVar1 = *(int *)(this + 0xc);
  iVar2 = *(int *)(this + 8);
  if (iVar1 != iVar2) {
    iVar3 = *(int *)(this + 0xc);
    *(int *)(this + 0xc) = iVar3 + 1;
    *(longlong *)((long)iVar3 * 8 + *(long *)this) = param_1;
  }
  return iVar1 != iVar2;
}

