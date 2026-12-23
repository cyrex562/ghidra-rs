
/* WARNING: Removing unreachable block (ram,0x0001400190d4) */

int FUN_140019070(longlong param_1,uint param_2,uint param_3,undefined4 *param_4,undefined4 *param_5
                 )

{
  longlong *plVar1;
  longlong lVar2;
  longlong lVar3;
  bool bVar4;
  bool bVar5;
  int iVar6;
  int iVar7;
  longlong lVar8;
  longlong lVar9;
  undefined *local_50;
  
  iVar7 = *(int *)(param_1 + 0x28);
  if (iVar7 < 1) {
    iVar7 = 0;
  }
  else {
    lVar8 = 0;
    bVar5 = false;
    lVar9 = 1;
    do {
      if ((param_2 == 0xc) || ((ulonglong)param_2 * 0x20 == lVar8)) {
        plVar1 = *(longlong **)(*(longlong *)(param_1 + 0x20) + 8 + lVar8);
        iVar6 = 0;
        if (plVar1 != (longlong *)0x0) {
          lVar2 = *plVar1;
          plVar1 = (longlong *)plVar1[1];
          plVar1[1] = lVar2;
          if (*(char *)((longlong)plVar1 + 0x24) == '\0') {
            lVar3 = *plVar1;
            if (*(longlong *)(lVar3 + 0x120) != 0) {
              if (param_3 == 0) {
                local_50 = (undefined *)0x0;
              }
              else {
                local_50 = *(undefined **)(lVar3 + 0xe0);
              }
              iVar6 = FUN_140029c70(*(longlong *)(lVar3 + 0x120),lVar2,(char *)(ulonglong)param_3,
                                    local_50,*(undefined8 *)(lVar3 + 0xe8),
                                    (uint)*(byte *)(lVar3 + 0xf),*(uint *)(lVar3 + 0xc0),
                                    *(undefined8 *)(lVar3 + 0x110),param_4,param_5);
              iVar7 = *(int *)(param_1 + 0x28);
            }
          }
          else {
            iVar6 = 6;
          }
        }
        if (iVar6 == 5) {
          iVar6 = 0;
          bVar5 = true;
        }
        param_4 = (undefined4 *)0x0;
        param_5 = (undefined4 *)0x0;
        if (iVar6 != 0) break;
      }
      else {
        iVar6 = 0;
      }
      lVar8 = lVar8 + 0x20;
      bVar4 = lVar9 < iVar7;
      lVar9 = lVar9 + 1;
    } while (bVar4);
    iVar7 = 5;
    if (!bVar5) {
      iVar7 = iVar6;
    }
    if (iVar6 != 0) {
      iVar7 = iVar6;
    }
  }
  return iVar7;
}

