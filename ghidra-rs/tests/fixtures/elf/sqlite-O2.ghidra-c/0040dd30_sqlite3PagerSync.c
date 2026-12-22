
ulong sqlite3PagerSync(long param_1,undefined8 param_2)

{
  byte bVar1;
  long lVar2;
  code *UNRECOVERED_JUMPTABLE;
  ulong uVar3;
  
  lVar2 = **(long **)(param_1 + 0x48);
  if (lVar2 != 0) {
    uVar3 = (**(code **)(lVar2 + 0x50))(*(long **)(param_1 + 0x48),0x15,param_2);
    if (((int)uVar3 != 0xc) && ((int)uVar3 != 0)) {
      return uVar3;
    }
  }
  uVar3 = 0;
  if (*(char *)(param_1 + 0xb) == '\0') {
    bVar1 = *(byte *)(param_1 + 0xe);
    uVar3 = (ulong)bVar1;
    if (bVar1 != 0) {
      UNRECOVERED_JUMPTABLE = *(code **)(**(long **)(param_1 + 0x48) + 0x28);
                    /* WARNING: Could not recover jumptable at 0x0040dd76. Too many branches */
                    /* WARNING: Treating indirect jump as call */
      uVar3 = (*UNRECOVERED_JUMPTABLE)(*(long **)(param_1 + 0x48),bVar1,UNRECOVERED_JUMPTABLE);
      return uVar3;
    }
  }
  return uVar3;
}

