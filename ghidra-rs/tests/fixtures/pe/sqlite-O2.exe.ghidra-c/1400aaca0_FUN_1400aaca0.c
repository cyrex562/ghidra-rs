
/* WARNING: Removing unreachable block (ram,0x0001400aad45) */

longlong FUN_1400aaca0(longlong param_1,longlong param_2,undefined8 param_3,undefined8 param_4)

{
  short sVar1;
  char cVar2;
  longlong lVar3;
  uint *puVar4;
  longlong lVar5;
  longlong lVar6;
  ulonglong uVar7;
  
  lVar5 = *(longlong *)(param_2 + 0x20);
  if (lVar5 == 0) {
    lVar5 = *(longlong *)(param_2 + 0x18);
    lVar6 = param_2;
    lVar3 = FUN_140002c10((ulonglong)*(ushort *)(param_2 + 0x60) + 1);
    *(longlong *)(param_2 + 0x20) = lVar3;
    if (lVar3 == 0) {
      if ((*(char *)(param_1 + 99) == '\0') && (*(char *)(param_1 + 100) == '\0')) {
        *(undefined1 *)(param_1 + 99) = 1;
        if (0 < *(int *)(param_1 + 0xe4)) {
          *(undefined4 *)(param_1 + 0x198) = 1;
        }
        *(int *)(param_1 + 0x1a0) = *(int *)(param_1 + 0x1a0) + 1;
        *(undefined2 *)(param_1 + 0x1a4) = 0;
        if (*(longlong *)(param_1 + 0x160) != 0) {
          *(undefined4 *)(*(longlong *)(param_1 + 0x160) + 0x18) = 7;
        }
      }
      lVar5 = 0;
    }
    else {
      if (*(short *)(param_2 + 0x60) == 0) {
        uVar7 = 0;
      }
      else {
        lVar3 = 4;
        uVar7 = 0;
        do {
          sVar1 = *(short *)(*(longlong *)(param_2 + 8) + uVar7 * 2);
          if ((longlong)sVar1 < 0) {
            if (sVar1 == -1) {
              cVar2 = 'D';
            }
            else {
              puVar4 = FUN_14007bd30(*(char **)(*(longlong *)(param_2 + 0x50) + lVar3 * 2),lVar6,
                                     param_3,param_4);
              cVar2 = (char)puVar4;
              if (cVar2 < 'B') goto LAB_1400aad3c;
            }
LAB_1400aad67:
            if ('B' < cVar2) {
              cVar2 = 'C';
            }
          }
          else {
            cVar2 = *(char *)(*(longlong *)(lVar5 + 8) + 0xc + (longlong)sVar1 * 0x18);
            if ('A' < cVar2) goto LAB_1400aad67;
LAB_1400aad3c:
            cVar2 = 'A';
          }
          *(char *)(*(longlong *)(param_2 + 0x20) + uVar7) = cVar2;
          uVar7 = uVar7 + 1;
          lVar3 = lVar3 + 0x10;
        } while (uVar7 < *(ushort *)(param_2 + 0x60));
        lVar3 = *(longlong *)(param_2 + 0x20);
      }
      *(undefined1 *)(lVar3 + uVar7) = 0;
      lVar5 = *(longlong *)(param_2 + 0x20);
    }
  }
  return lVar5;
}

