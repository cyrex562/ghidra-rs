
int FUN_1400caa60(undefined **param_1,longlong param_2,undefined *param_3,byte *param_4,int param_5)

{
  byte bVar1;
  undefined1 uVar2;
  bool bVar3;
  int iVar4;
  undefined7 extraout_var;
  uint uVar5;
  longlong *plVar6;
  int iVar7;
  longlong lVar8;
  undefined *puVar9;
  undefined *local_40;
  
  local_40 = (undefined *)0x0;
  uVar2 = 1;
  if ((param_5 == 0) && (uVar2 = 0xff, param_2 != 0)) {
    uVar5 = *(int *)(param_3 + 0x28) - 1;
    if (*(int *)(param_3 + 0x28) < 1) {
LAB_1400cab56:
      uVar2 = (undefined1)uVar5;
    }
    else {
      plVar6 = (longlong *)((ulonglong)uVar5 * 0x20 + *(longlong *)(param_3 + 0x20));
      do {
        if (*plVar6 != 0) {
          lVar8 = 0;
          do {
            bVar1 = *(byte *)(*plVar6 + lVar8);
            if (bVar1 == *(byte *)(param_2 + lVar8)) {
              if ((ulonglong)bVar1 == 0) goto LAB_1400cab56;
            }
            else if ((&DAT_1400fd2b0)[bVar1] != (&DAT_1400fd2b0)[*(byte *)(param_2 + lVar8)]) break;
            lVar8 = lVar8 + 1;
          } while( true );
        }
        if (uVar5 == 0) {
          lVar8 = 0;
          do {
            bVar1 = (&DAT_1400ff83a)[lVar8];
            if (bVar1 == *(byte *)(param_2 + lVar8)) {
              if ((ulonglong)bVar1 == 0) {
                uVar2 = 0;
                goto LAB_1400cab5c;
              }
            }
            else if ((&DAT_1400fd2b0)[bVar1] != (&DAT_1400fd2b0)[*(byte *)(param_2 + lVar8)]) break;
            lVar8 = lVar8 + 1;
          } while( true );
        }
        plVar6 = plVar6 + -4;
        bVar3 = 0 < (int)uVar5;
        uVar5 = uVar5 - 1;
      } while (bVar3);
    }
  }
LAB_1400cab5c:
  param_3[0xc4] = uVar2;
  puVar9 = (undefined *)0x0;
  FUN_1400d1de0((undefined1 (*) [16])(param_1 + 1),0,0x188);
  *(undefined1 *)((longlong)param_1 + 0x10c) = 2;
  *param_1 = param_3;
  *(undefined4 *)(param_1 + 0x17) = 1;
  if (param_4 == (byte *)0x0) {
    iVar4 = 7;
  }
  else {
    bVar3 = FUN_140015100(param_1,param_4,(double *)&local_40);
    iVar4 = (int)CONCAT71(extraout_var,bVar3);
    puVar9 = local_40;
  }
  param_1[1] = puVar9;
  iVar7 = 7;
  if (param_3[99] == '\0') {
    iVar7 = iVar4;
  }
  if ((((iVar7 == 0) && (iVar7 = 0, param_1[0x27] == (undefined *)0x0)) &&
      (param_1[0x28] == (undefined *)0x0)) && (param_1[0x29] == (undefined *)0x0)) {
    iVar7 = 0xb;
    FUN_140005f90(0xb,(undefined1 (*) [16])"%s at line %d of [%.10s]",2.65300971172837e-314,0x1aa4a)
    ;
  }
  param_3[0xc4] = 0;
  return iVar7;
}

