
void FUN_14002f900(undefined1 *param_1)

{
  longlong lVar1;
  int iVar2;
  
  lVar1 = *(longlong *)(param_1 + 0x18);
  if (lVar1 != 0) {
    if (DAT_14011ca28 != 0) {
      iVar2 = (*DAT_14011ca60)(lVar1);
      DAT_14011e7a0 = DAT_14011e7a0 - iVar2;
      DAT_14011e7e8 = DAT_14011e7e8 + -1;
    }
    (*DAT_14011ca50)(lVar1);
  }
  *(undefined8 *)(param_1 + 0x18) = 0;
  *param_1 = 1;
  return;
}

