
void cellSizePtrNoPayload(undefined8 param_1,long param_2)

{
  bool bVar1;
  ulong uVar2;
  
  uVar2 = 4;
  do {
    if (-1 < *(char *)(param_2 + uVar2)) {
      return;
    }
    bVar1 = uVar2 < 0xc;
    uVar2 = uVar2 + 1;
  } while (bVar1);
  return;
}

