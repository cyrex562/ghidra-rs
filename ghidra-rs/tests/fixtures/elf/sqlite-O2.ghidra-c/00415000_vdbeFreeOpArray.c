
void vdbeFreeOpArray(undefined8 param_1,ulong param_2,int param_3)

{
  ulong uVar1;
  
  if (param_2 == 0) {
    return;
  }
  for (uVar1 = param_2 + ((long)param_3 * 3 + -3) * 8; param_2 <= uVar1; uVar1 = uVar1 - 0x18) {
    while (-7 < *(char *)(uVar1 + 1)) {
      uVar1 = uVar1 - 0x18;
      if (uVar1 < param_2) goto LAB_00415068;
    }
    freeP4(param_1,(int)*(char *)(uVar1 + 1),*(undefined8 *)(uVar1 + 0x10));
  }
LAB_00415068:
  sqlite3DbFreeNN(param_1,param_2);
  return;
}

