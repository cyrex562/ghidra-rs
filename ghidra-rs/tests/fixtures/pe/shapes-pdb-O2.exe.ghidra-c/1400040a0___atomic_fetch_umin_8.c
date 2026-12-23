
ulong64 __cdecl __atomic_fetch_umin_8(ulong64 *param_1,ulong64 param_2,int param_3)

{
  ulonglong uVar1;
  ulonglong uVar2;
  ulong64 uVar3;
  bool bVar4;
  
  uVar2 = *param_1;
  do {
    uVar3 = param_2;
    if (uVar2 <= param_2) {
      uVar3 = uVar2;
    }
    LOCK();
    uVar1 = *param_1;
    bVar4 = uVar2 == uVar1;
    if (bVar4) {
      *param_1 = uVar3;
    }
    else {
      uVar2 = uVar1;
    }
    UNLOCK();
  } while (!bVar4);
  return uVar2;
}

