
undefined8 FUN_14001d630(longlong param_1,longlong param_2,uint param_3,ulonglong param_4)

{
  int iVar1;
  uint uVar2;
  undefined4 uVar3;
  char *pcVar4;
  byte *pbVar5;
  undefined8 uVar6;
  double dVar7;
  ulonglong uVar8;
  int iVar9;
  longlong local_238 [3];
  undefined8 uStack_220;
  uint local_44;
  
  uStack_220 = 0;
  local_238[0] = 0;
  local_238[1] = 0;
  local_238[2] = param_4 & 0x7fffffffffffffff;
  if ((int)param_3 < 1) {
    uVar6 = 0;
  }
  else {
    iVar9 = 0;
    pbVar5 = (byte *)local_238;
    do {
      while (iVar1 = (*(code *)PTR_WriteFile_14011c5c0)
                               (*(undefined8 *)(param_1 + 0x10),param_2,param_3,&local_44,pbVar5),
            iVar1 == 0) {
        uVar2 = (*(code *)PTR_GetLastError_14011c278)();
        if ((DAT_14011cc08 <= iVar9) ||
           ((((0x3b < uVar2 - 5 ||
              ((0x804000018000001U >> ((ulonglong)(uVar2 - 5) & 0x3f) & 1) == 0)) &&
             (uVar2 != 0x4cf)) && (uVar2 != 0x79)))) {
LAB_14001d773:
          *(uint *)(param_1 + 0x20) = uVar2;
          if ((uVar2 == 0x70) || (uVar2 == 0x27)) {
            local_238[0] = (ulonglong)local_238[0]._1_7_ << 8;
            pbVar5 = (byte *)local_238;
            FUN_14001f4e0(uVar2,500,(longlong)pbVar5);
            while ((0xd < *pbVar5 || ((0x2401U >> (*pbVar5 & 0x1f) & 1) == 0))) {
              pbVar5 = pbVar5 + 1;
            }
            *pbVar5 = 0;
            uVar6 = 0xd;
            uVar3 = 0xd;
            dVar7 = 2.23569645399622e-319;
          }
          else {
            local_238[0] = (ulonglong)local_238[0]._1_7_ << 8;
            FUN_14001f4e0(uVar2,500,(longlong)pbVar5);
            while ((0xd < *pbVar5 || ((0x2401U >> (*pbVar5 & 0x1f) & 1) == 0))) {
              pbVar5 = pbVar5 + 1;
            }
            *pbVar5 = 0;
            uVar6 = 0x30a;
            uVar3 = 0x30a;
            dVar7 = 2.23594348681915e-319;
          }
          pcVar4 = "os_win.c:%d: (%lu) %s(%s) - %s";
          uVar8 = (ulonglong)uVar2;
          goto LAB_14001d886;
        }
        iVar9 = iVar9 + 1;
        (*(code *)PTR_Sleep_14011c530)(DAT_14011cc0c * iVar9);
      }
      if (param_3 <= local_44 - 1) {
        uVar2 = (*(code *)PTR_GetLastError_14011c278)();
        goto LAB_14001d773;
      }
      param_4 = param_4 + local_44;
      local_238[2] = param_4 & 0x7fffffffffffffff;
      param_2 = param_2 + (ulonglong)local_44;
      param_3 = param_3 - local_44;
    } while (0 < (int)param_3);
    uVar6 = 0;
    if (iVar9 != 0) {
      dVar7 = (double)(ulonglong)(uint)(((iVar9 + 1) * iVar9 * DAT_14011cc0c) / 2);
      pcVar4 = "delayed %dms for lock/sharing conflict at line %d";
      uVar3 = 0x1b;
      uVar8 = 0xb0ca;
LAB_14001d886:
      FUN_140005f90(uVar3,(undefined1 (*) [16])pcVar4,dVar7,uVar8);
    }
  }
  return uVar6;
}

