
void FUN_140082a20(longlong *param_1,undefined4 param_2,longlong *param_3,undefined2 param_4)

{
  uint uVar1;
  longlong lVar2;
  longlong lVar3;
  longlong lVar4;
  uint uVar5;
  longlong *plVar6;
  
  FUN_140073cc0(param_1,0x93,param_2,0,0,param_3,0xfffffff9);
  if (0 < (longlong)(int)param_1[0x13]) {
    *(undefined2 *)(param_1[0x12] + -0x16 + (longlong)(int)param_1[0x13] * 0x18) = param_4;
  }
  lVar4 = *param_1;
  uVar1 = *(uint *)(lVar4 + 0x28);
  if ((int)uVar1 < 1) goto LAB_140082b71;
  if (*(char *)(*(longlong *)(*(longlong *)(lVar4 + 0x20) + 8) + 0x11) != '\0') {
    *(byte *)(param_1 + 0x1b) = *(byte *)(param_1 + 0x1b) | 1;
  }
  if (uVar1 == 1) {
    uVar5 = *(uint *)((longlong)param_1 + 0xd4) | 1;
  }
  else {
    uVar5 = *(uint *)((longlong)param_1 + 0xd4) | 3;
    if (uVar1 != 2) {
      lVar4 = *(longlong *)(lVar4 + 0x20);
      lVar3 = 2;
      if (uVar1 != 3) {
        plVar6 = (longlong *)(lVar4 + 0x68);
        lVar2 = 2;
        do {
          lVar3 = lVar2;
          if (*(char *)(plVar6[-4] + 0x11) != '\0') {
            *(uint *)(param_1 + 0x1b) = *(uint *)(param_1 + 0x1b) | 1 << ((byte)lVar3 & 0x1f);
          }
          if (*(char *)(*plVar6 + 0x11) != '\0') {
            *(uint *)(param_1 + 0x1b) = *(uint *)(param_1 + 0x1b) | 1 << ((byte)(lVar3 + 1) & 0x1f);
          }
          uVar5 = uVar5 | 1 << ((uint)lVar3 & 0x1f) | 1 << ((uint)(lVar3 + 1) & 0x1f);
          plVar6 = plVar6 + 8;
          lVar2 = lVar3 + 2;
        } while (lVar3 + -2 != (ulonglong)(uVar1 & 0x7ffffffe) - 4);
        if ((uVar1 & 1) == 0) goto LAB_140082b6b;
        lVar3 = lVar3 + 2;
      }
      uVar5 = uVar5 | 1 << ((uint)lVar3 & 0x1f);
      if (*(char *)(*(longlong *)(lVar4 + 8 + lVar3 * 0x20) + 0x11) != '\0') {
        *(uint *)(param_1 + 0x1b) = *(uint *)(param_1 + 0x1b) | 1 << ((byte)lVar3 & 0x1f);
      }
    }
  }
LAB_140082b6b:
  *(uint *)((longlong)param_1 + 0xd4) = uVar5;
LAB_140082b71:
  lVar4 = *(longlong *)(param_1[3] + 0xa0);
  if (lVar4 == 0) {
    lVar4 = param_1[3];
  }
  *(undefined1 *)(lVar4 + 0x21) = 1;
  return;
}

