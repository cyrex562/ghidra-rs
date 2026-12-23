
undefined8 FUN_14001d3e0(longlong param_1,undefined8 *param_2,uint param_3,ulonglong param_4)

{
  longlong lVar1;
  int iVar2;
  int iVar3;
  uint uVar4;
  undefined8 uVar5;
  byte *pbVar6;
  ulonglong uVar7;
  byte local_268 [512];
  undefined8 local_68;
  undefined8 uStack_60;
  ulonglong local_58;
  undefined8 uStack_50;
  uint local_44;
  
  lVar1 = *(longlong *)(param_1 + 0x50);
  if (lVar1 - param_4 != 0 && (longlong)param_4 <= lVar1) {
    if ((longlong)(param_4 + (longlong)(int)param_3) <= lVar1) {
      FUN_1400d2d90(param_2,(undefined8 *)(param_4 + *(longlong *)(param_1 + 0x48)),
                    (longlong)(int)param_3);
      return 0;
    }
    iVar2 = (int)(lVar1 - param_4);
    uVar7 = (ulonglong)iVar2;
    FUN_1400d2d90(param_2,(undefined8 *)(*(longlong *)(param_1 + 0x48) + param_4),uVar7);
    param_2 = (undefined8 *)((longlong)param_2 + uVar7);
    param_3 = param_3 - iVar2;
    param_4 = param_4 + uVar7;
  }
  uStack_50 = 0;
  local_68 = 0;
  uStack_60 = 0;
  local_58 = param_4 & 0x7fffffffffffffff;
  iVar2 = (*(code *)PTR_ReadFile_14011c4e8)
                    (*(undefined8 *)(param_1 + 0x10),param_2,param_3,&local_44,&local_68);
  if (iVar2 == 0) {
    iVar2 = 0;
    do {
      iVar3 = (*(code *)PTR_GetLastError_14011c278)();
      if (iVar3 == 0x26) {
        if (iVar2 == 0) goto LAB_14001d5f9;
        break;
      }
      uVar4 = (*(code *)PTR_GetLastError_14011c278)();
      if ((DAT_14011cc08 <= iVar2) ||
         ((((0x3b < uVar4 - 5 || ((0x804000018000001U >> ((ulonglong)(uVar4 - 5) & 0x3f) & 1) == 0))
           && (uVar4 != 0x79)) && (uVar4 != 0x4cf)))) {
        *(uint *)(param_1 + 0x20) = uVar4;
        local_268[0] = 0;
        pbVar6 = local_268;
        FUN_14001f4e0(uVar4,500,(longlong)pbVar6);
        while ((0xd < *pbVar6 || ((0x2401U >> (*pbVar6 & 0x1f) & 1) == 0))) {
          pbVar6 = pbVar6 + 1;
        }
        *pbVar6 = 0;
        FUN_140005f90(0x10a,(undefined1 (*) [16])"os_win.c:%d: (%lu) %s(%s) - %s",
                      2.2301629187628e-319,(ulonglong)uVar4);
        return 0x10a;
      }
      iVar2 = iVar2 + 1;
      (*(code *)PTR_Sleep_14011c530)(DAT_14011cc0c * iVar2);
      iVar3 = (*(code *)PTR_ReadFile_14011c4e8)
                        (*(undefined8 *)(param_1 + 0x10),param_2,param_3,&local_44,&local_68);
    } while (iVar3 == 0);
    FUN_140005f90(0x1b,(undefined1 (*) [16])"delayed %dms for lock/sharing conflict at line %d",
                  (double)(ulonglong)(uint)(((iVar2 + 1) * iVar2 * DAT_14011cc0c) / 2),0xb055);
  }
LAB_14001d5f9:
  uVar5 = 0;
  if (local_44 < param_3) {
    FUN_1400d1de0((undefined1 (*) [16])((longlong)param_2 + (ulonglong)local_44),0,
                  (ulonglong)(param_3 - local_44));
    uVar5 = 0x20a;
  }
  return uVar5;
}

