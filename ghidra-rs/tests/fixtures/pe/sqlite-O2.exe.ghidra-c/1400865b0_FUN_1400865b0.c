
undefined8 FUN_1400865b0(undefined8 *param_1,longlong param_2,int *param_3,char *param_4)

{
  byte bVar1;
  byte *pbVar2;
  bool bVar3;
  char cVar4;
  undefined7 extraout_var;
  int *piVar5;
  undefined7 extraout_var_00;
  undefined8 uVar6;
  byte *pbVar7;
  longlong lVar8;
  longlong lVar9;
  longlong lVar10;
  int *piVar11;
  int iVar12;
  undefined8 local_b8;
  code *pcStack_b0;
  undefined8 local_a8;
  undefined8 uStack_a0;
  undefined8 local_98;
  longlong local_90;
  undefined8 *local_88;
  longlong *local_80;
  undefined4 local_74;
  int *local_70;
  char *local_68;
  int local_5c [7];
  
  local_80 = (longlong *)*param_1;
  local_88 = param_1;
  local_70 = param_3;
  local_68 = param_4;
  if (*param_3 < 1) {
LAB_1400867fe:
    uVar6 = FUN_140089f60(local_80,param_2,local_70);
    return uVar6;
  }
  local_74 = **(undefined4 **)(param_2 + 0x20);
  piVar11 = param_3 + 2;
  iVar12 = 0;
LAB_140086650:
  pbVar2 = *(byte **)piVar11;
  if (pbVar2 != (byte *)0x0) {
    pbVar7 = pbVar2;
    do {
      if ((*(uint *)(pbVar7 + 4) & 0x41000) == 0) {
        if (*local_68 == 'G') goto LAB_14008660f;
        if (*pbVar7 != 0x3b) goto LAB_140086608;
        piVar5 = *(int **)(param_2 + 0x20);
        if ((longlong)*piVar5 < 1) goto LAB_140086608;
        lVar8 = *(longlong *)(pbVar7 + 8);
        lVar9 = 0;
        goto LAB_14008678d;
      }
      if ((*(uint *)(pbVar7 + 4) & 0x40000) == 0) {
        pbVar7 = pbVar7 + 0x10;
      }
      else {
        pbVar7 = (byte *)(*(longlong *)(pbVar7 + 0x20) + 8);
      }
      pbVar7 = *(byte **)pbVar7;
    } while (pbVar7 != (byte *)0x0);
  }
  goto LAB_14008663b;
LAB_14008678d:
  do {
    if ((*(byte *)(piVar5 + lVar9 * 8 + 7) & 3) == 0) {
      if (*(longlong *)(piVar5 + lVar9 * 8 + 4) == 0) {
        if (lVar8 == 0) {
LAB_1400867e9:
          local_5c[0] = (int)lVar9 + 1;
          if ((int)lVar9 < 0) goto LAB_14008660f;
          goto LAB_140086635;
        }
      }
      else if (lVar8 != 0) {
        lVar10 = 0;
        do {
          bVar1 = *(byte *)(*(longlong *)(piVar5 + lVar9 * 8 + 4) + lVar10);
          if (bVar1 == *(byte *)(lVar8 + lVar10)) {
            if ((ulonglong)bVar1 == 0) goto LAB_1400867e9;
          }
          else if ((&DAT_1400fd2b0)[bVar1] != (&DAT_1400fd2b0)[*(byte *)(lVar8 + lVar10)]) break;
          lVar10 = lVar10 + 1;
        } while( true );
      }
    }
    lVar9 = lVar9 + 1;
  } while (lVar9 != *piVar5);
LAB_140086608:
  local_5c[0] = 0;
LAB_14008660f:
  uVar6 = FUN_140089ee0((char *)pbVar7,local_5c);
  if ((int)uVar6 == 0) {
    *(undefined2 *)(piVar11 + 6) = 0;
    bVar3 = FUN_140082ca0(local_88,(longlong)pbVar2);
    if ((int)CONCAT71(extraout_var,bVar3) != 0) {
      return 1;
    }
    piVar5 = *(int **)(param_2 + 0x20);
    if (0 < *piVar5) {
      lVar8 = 8;
      lVar9 = 0;
      do {
        cVar4 = FUN_14007c680((longlong *)0x0,pbVar2,*(byte **)((longlong)piVar5 + lVar8),0xffffffff
                             );
        if ((int)CONCAT71(extraout_var_00,cVar4) == 0) {
          if (*(longlong *)(param_2 + 0x70) != 0) {
            local_b8 = 0;
            local_a8 = 0;
            uStack_a0 = 0;
            local_98 = 0;
            pcStack_b0 = FUN_14008a060;
            local_90 = param_2;
            FUN_14007c080((longlong)&local_b8,(longlong)pbVar2);
          }
          *(short *)(piVar11 + 6) = (short)lVar9 + 1;
        }
        lVar9 = lVar9 + 1;
        piVar5 = *(int **)(param_2 + 0x20);
        lVar8 = lVar8 + 0x20;
      } while (lVar9 < *piVar5);
    }
  }
  else {
    if (local_5c[0] - 0x10000U < 0xffff0001) {
      FUN_1400117e0(local_80);
      return 1;
    }
LAB_140086635:
    *(short *)(piVar11 + 6) = (short)local_5c[0];
  }
LAB_14008663b:
  iVar12 = iVar12 + 1;
  piVar11 = piVar11 + 8;
  if (*local_70 <= iVar12) goto LAB_1400867fe;
  goto LAB_140086650;
}

