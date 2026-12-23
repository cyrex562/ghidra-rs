
void FUN_1400294f0(undefined8 param_1,longlong param_2)

{
  ulonglong uVar1;
  bool bVar2;
  
  uVar1 = 4;
  do {
    if (-1 < *(char *)(param_2 + uVar1)) {
      return;
    }
    bVar2 = uVar1 < 0xc;
    uVar1 = uVar1 + 1;
  } while (bVar2);
  return;
}

