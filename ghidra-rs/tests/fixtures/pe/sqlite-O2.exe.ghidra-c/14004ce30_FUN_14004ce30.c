
int FUN_14004ce30(longlong *param_1,ulonglong param_2,undefined8 *param_3)

{
  longlong lVar1;
  longlong *plVar2;
  int iVar3;
  int iVar4;
  undefined1 (*pauVar5) [16];
  undefined8 local_58;
  ulonglong local_50;
  longlong local_48;
  undefined4 local_40;
  int local_3c;
  
  if ((DAT_14011cbb8 != (code *)0x0) && (iVar3 = (*DAT_14011cbb8)(0xca), iVar3 != 0)) {
    return 0xd0a;
  }
  lVar1 = *param_1;
  iVar3 = *(int *)(lVar1 + 4);
  pauVar5 = (undefined1 (*) [16])FUN_140002c10((longlong)iVar3);
  if (pauVar5 == (undefined1 (*) [16])0x0) {
    local_3c = 7;
    *param_3 = 0;
  }
  else {
    FUN_1400d1de0(pauVar5,0,(longlong)iVar3);
    iVar3 = (**(code **)(lVar1 + 0x28))(lVar1,0,pauVar5,0x101e,&local_3c);
    if (iVar3 == 0) {
      *param_3 = pauVar5;
      local_3c = 0;
      local_58 = 0x7fff0000;
      if (*(longlong *)*pauVar5 != 0) {
        (**(code **)(*(longlong *)*pauVar5 + 0x50))(pauVar5,0x12,&local_58);
      }
      if (((0 < (longlong)param_2) &&
          (plVar2 = (longlong *)*param_3, (longlong)param_2 <= (longlong)(int)param_1[0x17])) &&
         (2 < *(int *)*plVar2)) {
        local_48 = 0;
        local_40 = 0x1000;
        local_50 = param_2;
        (**(code **)((int *)*plVar2 + 0x14))(plVar2,6,&local_40);
        (**(code **)(*plVar2 + 0x50))(plVar2,5,&local_50);
        (**(code **)(*plVar2 + 0x88))(plVar2,0,local_50 & 0xffffffff,&local_48);
        if (local_48 != 0) {
          (**(code **)(*plVar2 + 0x90))(plVar2,0);
        }
      }
    }
    else {
      if (DAT_14011ca28 != 0) {
        iVar4 = (*DAT_14011ca60)(pauVar5);
        DAT_14011e7a0 = DAT_14011e7a0 - iVar4;
        DAT_14011e7e8 = DAT_14011e7e8 + -1;
      }
      (*DAT_14011ca50)(pauVar5);
      *param_3 = 0;
      local_3c = iVar3;
    }
  }
  return local_3c;
}

