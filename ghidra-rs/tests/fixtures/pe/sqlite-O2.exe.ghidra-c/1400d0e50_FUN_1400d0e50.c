
void FUN_1400d0e50(longlong *param_1)

{
  code *pcVar1;
  longlong lVar2;
  uint uVar3;
  int iVar4;
  longlong lVar5;
  bool bVar6;
  longlong local_40;
  
  if (DAT_14011eb58 != 0) {
    lVar5 = 0;
    do {
      if (DAT_14011eb58 <= (uint)lVar5) {
        return;
      }
      pcVar1 = *(code **)(DAT_14011eb60 + lVar5 * 8);
      local_40 = 0;
      if (pcVar1 == (code *)0x0) {
        bVar6 = true;
      }
      else {
        uVar3 = (*pcVar1)(param_1,&local_40,0);
        bVar6 = uVar3 == 0;
        if (!bVar6) {
          FUN_14000a390(param_1,uVar3,0x1401088a2);
        }
        lVar2 = local_40;
        if (local_40 != 0) {
          if (DAT_14011ca28 != 0) {
            iVar4 = (*DAT_14011ca60)(local_40);
            DAT_14011e7a0 = DAT_14011e7a0 - iVar4;
            DAT_14011e7e8 = DAT_14011e7e8 + -1;
          }
          (*DAT_14011ca50)(lVar2);
        }
      }
      lVar5 = lVar5 + 1;
    } while (bVar6);
  }
  return;
}

