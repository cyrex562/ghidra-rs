
/* WARNING: Removing unreachable block (ram,0x0001400aaaa3) */

void FUN_1400aa950(longlong param_1,undefined4 param_2,undefined4 param_3,undefined8 *param_4)

{
  byte bVar1;
  short sVar2;
  ushort uVar3;
  int *piVar4;
  uint uVar5;
  code *pcVar6;
  longlong lVar7;
  longlong lVar8;
  longlong lVar9;
  ulonglong uVar10;
  int iVar11;
  longlong *plVar12;
  undefined1 local_e8 [8];
  code *local_e0;
  code *local_d8;
  short local_c4;
  undefined4 local_c0;
  undefined8 local_b8;
  code *pcStack_b0;
  undefined8 local_a8;
  undefined8 uStack_a0;
  undefined8 local_98;
  longlong *local_90;
  longlong local_88;
  undefined4 local_80;
  undefined4 local_7c;
  undefined4 local_78;
  int local_74;
  undefined8 *local_70;
  undefined8 local_68;
  longlong local_60;
  longlong local_58;
  longlong local_50;
  undefined8 *local_48;
  
  local_90 = &local_88;
  if ((*(longlong *)(param_1 + 0x50) != 0) || ((*(byte *)(param_1 + 0x65) & 4) != 0)) {
    local_60 = *(longlong *)(param_1 + 0x18);
    local_a8 = 0;
    uStack_a0 = 0;
    local_b8 = 0;
    pcStack_b0 = (code *)0x0;
    local_98 = 0;
    local_68 = *(undefined8 *)*param_4;
    if (*(short *)(param_1 + 0x60) != 0) {
      local_50 = *(longlong *)(param_1 + 0x50) + 8;
      uVar10 = 0;
      local_80 = param_2;
      local_7c = param_3;
      local_70 = param_4;
      local_48 = param_4;
      do {
        sVar2 = *(short *)(*(longlong *)(param_1 + 8) + uVar10 * 2);
        iVar11 = (int)sVar2;
        if (iVar11 == -2) {
          local_88 = *(longlong *)(local_50 + uVar10 * 0x20);
          local_c4 = 1;
          local_e0 = FUN_14007bef0;
          local_d8 = FUN_14007c060;
          local_c0 = 0;
          if (local_88 != 0) {
            FUN_14007c080((longlong)local_e8,local_88);
            pcVar6 = FUN_1400aade0;
            if (local_c4 == 0) {
LAB_1400aab20:
              local_78 = (undefined4)uVar10;
              pcStack_b0 = pcVar6;
              if (local_48[4] != 0) {
                FUN_14007c080((longlong)&local_b8,local_48[4]);
              }
              piVar4 = (int *)local_48[2];
              if ((piVar4 != (int *)0x0) && (iVar11 = *piVar4, 0 < iVar11)) {
                plVar12 = (longlong *)(piVar4 + 2);
                for (; ((*plVar12 == 0 ||
                        (uVar5 = FUN_14007c080((longlong)&local_b8,*plVar12), uVar5 == 0)) &&
                       (1 < iVar11)); iVar11 = iVar11 + -1) {
                  plVar12 = plVar12 + 4;
                }
              }
              piVar4 = (int *)local_48[3];
              if ((piVar4 != (int *)0x0) && (iVar11 = *piVar4, 0 < iVar11)) {
                plVar12 = (longlong *)(piVar4 + 2);
                for (; ((*plVar12 == 0 ||
                        (uVar5 = FUN_14007c080((longlong)&local_b8,*plVar12), uVar5 == 0)) &&
                       (1 < iVar11)); iVar11 = iVar11 + -1) {
                  plVar12 = plVar12 + 4;
                }
              }
            }
          }
        }
        else if (-1 < sVar2) {
          uVar3 = *(ushort *)(*(longlong *)(local_60 + 8) + 0x12 + (longlong)iVar11 * 0x18);
          if ((uVar3 & 0x20) != 0) {
            if ((uVar3 & 0x200) != 0) {
              lVar9 = *(longlong *)(*(longlong *)(local_60 + 8) + (longlong)iVar11 * 0x18);
              lVar7 = FUN_1400d1d60(lVar9);
              lVar8 = lVar7 + lVar9;
              local_58 = lVar9;
              if ((uVar3 & 4) != 0) {
                lVar8 = FUN_1400d1d60(lVar8 + 1);
                lVar8 = local_58 + lVar8 + lVar7 + 1;
              }
              lVar9 = 0;
              do {
                bVar1 = *(byte *)(lVar8 + 1 + lVar9);
                if (bVar1 == "BINARY"[lVar9]) {
                  if ((ulonglong)bVar1 == 0) break;
                }
                else if ((&DAT_1400fd2b0)[bVar1] != (&DAT_1400fd2b0)[(byte)"BINARY"[lVar9]])
                goto LAB_1400aa9f0;
                lVar9 = lVar9 + 1;
              } while( true );
            }
            pcVar6 = FUN_1400aaec0;
            local_74 = iVar11;
            goto LAB_1400aab20;
          }
        }
LAB_1400aa9f0:
        uVar10 = uVar10 + 1;
      } while (uVar10 < *(ushort *)(param_1 + 0x60));
    }
  }
  return;
}

