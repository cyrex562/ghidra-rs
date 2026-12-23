
void FUN_1400b3210(ulonglong *param_1,longlong param_2,int param_3,int param_4,int *param_5,
                  int param_6)

{
  int iVar1;
  ulonglong uVar2;
  longlong lVar3;
  ulonglong uVar4;
  longlong *plVar5;
  int iVar6;
  uint uVar7;
  longlong lVar8;
  int *piVar9;
  longlong lVar10;
  longlong lVar11;
  uint local_48;
  int local_44;
  
  uVar2 = param_1[2];
  lVar11 = *(longlong *)(param_2 + 0x10);
  if ((*(byte *)(param_2 + 0x30) & 0x80) != 0) {
    if (lVar11 == 0) {
      return;
    }
    lVar10 = lVar11;
    do {
      if ((*(uint *)(lVar10 + 100) & 3) == 2) goto LAB_1400b3268;
      lVar10 = *(longlong *)(lVar10 + 0x28);
    } while (lVar10 != 0);
  }
  lVar10 = 0;
LAB_1400b3268:
  if (lVar11 != 0) {
    iVar6 = -1;
    lVar8 = 0;
    piVar9 = param_5;
    local_44 = param_3;
    do {
      if (param_5 == (int *)0x0) {
        if (lVar11 != lVar10) goto LAB_1400b32d5;
      }
      else if ((lVar11 != lVar10) && (*piVar9 != 0)) {
LAB_1400b32d5:
        if (param_6 != param_4) {
          iVar6 = FUN_14008b730(param_1,lVar11,local_44,0,1,&local_48,lVar8,iVar6);
          iVar1 = *(int *)(uVar2 + 0x98);
          lVar8 = (longlong)iVar1;
          uVar7 = (uint)*(ushort *)
                         (lVar11 + 0x5e + (ulonglong)((*(byte *)(lVar11 + 100) & 8) == 0) * 2);
          if (iVar1 < *(int *)(uVar2 + 0x9c)) {
            *(int *)(uVar2 + 0x98) = iVar1 + 1;
            lVar3 = *(longlong *)(uVar2 + 0x90);
            *(undefined4 *)(lVar3 + lVar8 * 0x18) = 0x8a;
            *(int *)(lVar3 + 4 + lVar8 * 0x18) = param_4;
            *(int *)(lVar3 + 8 + lVar8 * 0x18) = iVar6;
            *(uint *)(lVar3 + 0xc + lVar8 * 0x18) = uVar7;
            *(undefined8 *)(lVar3 + 0x10 + lVar8 * 0x18) = 0;
          }
          else {
            FUN_1400535b0(uVar2,0x8a,param_4,iVar6,uVar7);
          }
          if (0 < (longlong)*(int *)(uVar2 + 0x98)) {
            *(undefined2 *)
             (*(longlong *)(uVar2 + 0x90) + -0x16 + (longlong)*(int *)(uVar2 + 0x98) * 0x18) = 1;
          }
          if (local_48 != 0) {
            uVar4 = param_1[2];
            plVar5 = *(longlong **)(uVar4 + 0x18);
            if (*(int *)((longlong)plVar5 + 0x44) + (int)plVar5[9] < 0) {
              FUN_14007fcb0(plVar5,uVar4,~local_48);
            }
            else {
              *(undefined4 *)(plVar5[10] + (longlong)(int)~local_48 * 4) =
                   *(undefined4 *)(uVar4 + 0x98);
            }
          }
          lVar8 = lVar11;
        }
      }
      lVar11 = *(longlong *)(lVar11 + 0x28);
      param_4 = param_4 + 1;
      piVar9 = piVar9 + 1;
    } while (lVar11 != 0);
  }
  return;
}

