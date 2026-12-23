
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

void FUN_1400d06d0(undefined8 *param_1)

{
  longlong lVar1;
  ulonglong *puVar2;
  int iVar3;
  
  lVar1 = param_1[4];
  if (*(short *)((longlong)param_1 + 0x14) == 0) {
    puVar2 = (ulonglong *)*param_1;
    if (puVar2 != (ulonglong *)0x0) {
      if ((puVar2 < DAT_14011eb00) || (DAT_14011eb08 <= puVar2)) {
        iVar3 = (*DAT_14011ca60)(puVar2);
        _DAT_14011e7b0 = _DAT_14011e7b0 - iVar3;
        if (DAT_14011ca28 != 0) {
          iVar3 = (*DAT_14011ca60)(puVar2);
          DAT_14011e7a0 = DAT_14011e7a0 - iVar3;
          DAT_14011e7e8 = DAT_14011e7e8 + -1;
        }
        (*DAT_14011ca50)(puVar2);
      }
      else {
        DAT_14011e7a8 = DAT_14011e7a8 + -1;
        *puVar2 = (ulonglong)DAT_14011eb18;
        DAT_14011eb20 = DAT_14011eb20 + 1;
        DAT_14011eb24 = (uint)(DAT_14011eb20 < DAT_14011eafc);
        DAT_14011eb18 = puVar2;
      }
    }
  }
  else {
    param_1[3] = *(undefined8 *)(lVar1 + 0x48);
    *(undefined8 **)(lVar1 + 0x48) = param_1;
  }
  **(int **)(lVar1 + 8) = **(int **)(lVar1 + 8) + -1;
  return;
}

