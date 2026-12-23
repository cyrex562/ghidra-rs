
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

void FUN_14002b7c0(longlong param_1)

{
  int iVar1;
  undefined8 *puVar2;
  
  if (*(longlong *)(param_1 + 0x88) != 0) {
    puVar2 = (undefined8 *)(*(longlong *)(param_1 + 0x88) + -4);
    *(undefined8 **)(param_1 + 0x88) = puVar2;
    if ((puVar2 < DAT_14011eb00) || (DAT_14011eb08 <= puVar2)) {
      iVar1 = (*DAT_14011ca60)(puVar2);
      _DAT_14011e7b0 = _DAT_14011e7b0 - iVar1;
      if (DAT_14011ca28 != 0) {
        iVar1 = (*DAT_14011ca60)(puVar2);
        DAT_14011e7a0 = DAT_14011e7a0 - iVar1;
        DAT_14011e7e8 = DAT_14011e7e8 + -1;
      }
      (*DAT_14011ca50)(puVar2);
    }
    else {
      DAT_14011e7a8 = DAT_14011e7a8 + -1;
      *puVar2 = DAT_14011eb18;
      DAT_14011eb20 = DAT_14011eb20 + 1;
      DAT_14011eb24 = (uint)(DAT_14011eb20 < DAT_14011eafc);
      DAT_14011eb18 = puVar2;
    }
    *(undefined8 *)(param_1 + 0x88) = 0;
  }
  return;
}

