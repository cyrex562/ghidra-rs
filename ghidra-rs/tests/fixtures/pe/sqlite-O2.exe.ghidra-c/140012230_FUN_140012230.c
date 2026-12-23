
uint FUN_140012230(uint *param_1,double *param_2,undefined8 *param_3,longlong *param_4)

{
  ushort uVar1;
  longlong lVar2;
  longlong lVar3;
  uint uVar4;
  undefined8 uVar5;
  char *pcVar6;
  undefined8 *puVar7;
  char *pcVar8;
  
  lVar2 = *(longlong *)(param_1 + 6);
  lVar3 = *(longlong *)(lVar2 + 0x70);
  *(undefined2 *)(lVar3 + 0x40) = 4;
  *(double **)(lVar3 + 0x38) = param_2;
  puVar7 = param_3;
  if (*(int *)(lVar2 + 0x34) < 5) {
    uVar4 = FUN_140008ab0(*(double **)(param_1 + 6),param_2,(double)param_3,param_4);
  }
  else {
    *(undefined4 *)(lVar2 + 0x34) = 4;
    uVar4 = FUN_140034470(lVar2);
  }
  if (uVar4 == 100) {
    lVar2 = **(longlong **)(lVar2 + 0x80);
    uVar1 = (ushort)param_1[2];
    if (uVar1 < *(ushort *)(lVar2 + 0x52)) {
      uVar4 = *(uint *)(lVar2 + 0x78 + (ulonglong)uVar1 * 4);
      if (0xb < uVar4) {
        param_1[1] = *(uint *)(lVar2 + (ulonglong)uVar1 * 4 + 0x78 +
                              (longlong)*(short *)(lVar2 + 0x50) * 4);
        if (uVar4 < 0x80) {
          uVar4 = (uint)(byte)(&DAT_1400ff5a0)[uVar4];
        }
        else {
          uVar4 = uVar4 - 0xc >> 1;
        }
        *param_1 = uVar4;
        lVar2 = *(longlong *)(lVar2 + 0x38);
        *(longlong *)(param_1 + 4) = lVar2;
        *(byte *)(lVar2 + 1) = *(byte *)(lVar2 + 1) | 0x10;
        *(undefined1 *)(*(longlong *)(lVar2 + 8) + 0x13) = 1;
        uVar5 = 0;
        uVar4 = 0;
        goto LAB_1400123af;
      }
      pcVar6 = "integer";
      if (uVar4 == 7) {
        pcVar6 = "real";
      }
      pcVar8 = "null";
      if (uVar4 != 0) {
        pcVar8 = pcVar6;
      }
    }
    else {
      pcVar8 = "null";
    }
    pcVar6 = "cannot open value of type %s";
    uVar5 = FUN_140011980();
    FUN_140009ec0(*(longlong **)(param_1 + 6),(longlong *)pcVar6,(double)pcVar8,param_4);
    param_1[6] = 0;
    param_1[7] = 0;
    uVar4 = 1;
  }
  else if (*(longlong **)(param_1 + 6) == (longlong *)0x0) {
    uVar5 = 0;
  }
  else {
    uVar4 = FUN_140009ec0(*(longlong **)(param_1 + 6),(longlong *)param_2,(double)puVar7,param_4);
    param_1[6] = 0;
    param_1[7] = 0;
    if (uVar4 == 0) {
      uVar5 = FUN_140011980();
      uVar4 = 1;
    }
    else {
      FUN_140013c40(*(longlong *)(param_1 + 8),param_2,puVar7,param_4);
      uVar5 = FUN_140011980();
    }
  }
LAB_1400123af:
  *param_3 = uVar5;
  return uVar4;
}

