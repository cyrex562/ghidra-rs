
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

undefined8 FUN_14001b730(longlong *param_1,uint param_2,uint param_3,int param_4)

{
  longlong *plVar1;
  uint uVar2;
  int iVar3;
  undefined8 uVar4;
  undefined8 *puVar5;
  uint uVar6;
  
  plVar1 = (longlong *)param_1[1];
  plVar1[1] = *param_1;
  *(char *)((longlong)plVar1 + 0x26) = (char)param_3;
  uVar6 = *(int *)((longlong)plVar1 + 0x34) - (int)plVar1[7];
  if ((int)uVar6 < (int)param_3) {
    uVar6 = param_3;
  }
  uVar4 = 8;
  if ((*(byte *)(plVar1 + 5) & 2) == 0) {
    if ((param_2 - 0x200 < 0xfe01) && ((param_2 + 0x1ffff & param_2) == 0)) {
      uVar2 = 0x400;
      if ((int)uVar6 < 0x21) {
        uVar2 = param_2;
      }
      if (param_2 != 0x200) {
        uVar2 = param_2;
      }
      *(uint *)((longlong)plVar1 + 0x34) = uVar2;
      if (plVar1[0x11] != 0) {
        puVar5 = (undefined8 *)(plVar1[0x11] + -4);
        plVar1[0x11] = (longlong)puVar5;
        if ((puVar5 < DAT_14011eb00) || (DAT_14011eb08 <= puVar5)) {
          iVar3 = (*DAT_14011ca60)(puVar5);
          _DAT_14011e7b0 = _DAT_14011e7b0 - iVar3;
          if (DAT_14011ca28 != 0) {
            iVar3 = (*DAT_14011ca60)(puVar5);
            DAT_14011e7a0 = DAT_14011e7a0 - iVar3;
            DAT_14011e7e8 = DAT_14011e7e8 + -1;
          }
          (*DAT_14011ca50)(puVar5);
        }
        else {
          DAT_14011e7a8 = DAT_14011e7a8 + -1;
          *puVar5 = DAT_14011eb18;
          DAT_14011eb20 = DAT_14011eb20 + 1;
          DAT_14011eb24 = (uint)(DAT_14011eb20 < DAT_14011eafc);
          DAT_14011eb18 = puVar5;
        }
        plVar1[0x11] = 0;
      }
    }
    uVar4 = FUN_140021d10(*plVar1,(uint *)((longlong)plVar1 + 0x34),uVar6);
    *(uint *)(plVar1 + 7) = *(int *)((longlong)plVar1 + 0x34) - (uVar6 & 0xffff);
    if (param_4 != 0) {
      *(byte *)(plVar1 + 5) = *(byte *)(plVar1 + 5) | 2;
    }
  }
  return uVar4;
}

