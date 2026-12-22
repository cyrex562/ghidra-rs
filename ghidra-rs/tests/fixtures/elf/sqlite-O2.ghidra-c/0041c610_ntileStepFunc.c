
void ntileStepFunc(undefined8 *param_1,undefined8 param_2,undefined8 *param_3)

{
  long lVar1;
  long *plVar2;
  long lVar3;
  
  if ((*(byte *)(param_1[2] + 9) & 0x20) == 0) {
    plVar2 = (long *)createAggContext(param_1,0x18);
  }
  else {
    plVar2 = *(long **)(param_1[2] + 0x10);
  }
  if (plVar2 != (long *)0x0) {
    lVar3 = *plVar2;
    if (lVar3 == 0) {
      lVar1 = sqlite3VdbeIntValue(*param_3);
      plVar2[1] = lVar1;
      if (lVar1 < 1) {
        *(undefined4 *)((long)param_1 + 0x24) = 1;
        sqlite3VdbeMemSetStr
                  (*param_1,"argument of ntile must be a positive integer",0xffffffffffffffff,1,
                   0xffffffffffffffff);
        lVar3 = *plVar2;
      }
    }
    *plVar2 = lVar3 + 1;
  }
  return;
}

