
ulonglong * FUN_140007990(ulonglong *param_1)

{
  ulonglong uVar1;
  longlong *plVar2;
  ulonglong *puVar3;
  int iVar4;
  undefined8 in_R8;
  undefined8 in_R9;
  
  uVar1 = *param_1;
  plVar2 = (longlong *)FUN_140038b30();
  puVar3 = param_1 + -0xc;
  if (uVar1 >> 8 == 0x434c4e47432b2b) {
    iVar4 = -(int)param_1[-5];
    if (iVar4 < 0) {
      iVar4 = (int)param_1[-5];
    }
    *(int *)(param_1 + -5) = iVar4 + 1;
    if (puVar3 != (ulonglong *)*plVar2) {
      param_1[-6] = (ulonglong)*plVar2;
      *plVar2 = (longlong)puVar3;
    }
    *(int *)(plVar2 + 1) = (int)plVar2[1] + -1;
    puVar3 = (ulonglong *)param_1[-1];
  }
  else {
    if (*plVar2 != 0) {
                    /* WARNING: Subroutine does not return */
      FUN_140005b00(puVar3,0x434c4e47432b2b,in_R8,in_R9);
    }
    *plVar2 = (longlong)puVar3;
    puVar3 = param_1 + 8;
  }
  return puVar3;
}

