
undefined8 FUN_140086ed0(undefined8 *param_1,char *param_2)

{
  longlong lVar1;
  longlong *plVar2;
  undefined8 uVar3;
  undefined8 uVar4;
  undefined8 uVar5;
  undefined8 uVar6;
  undefined8 uVar7;
  undefined8 uVar8;
  undefined8 *puVar9;
  undefined8 uVar10;
  int *piVar11;
  char *pcVar12;
  undefined8 *puVar13;
  uint *puVar14;
  int iVar15;
  undefined8 local_58;
  undefined8 uStack_50;
  
  if (*(longlong *)(param_2 + 0x50) == 0) {
    return 0;
  }
  puVar14 = *(uint **)(param_2 + 0x48);
  if (puVar14 == (uint *)0x0) {
    return 0;
  }
  pcVar12 = param_2;
  while ((*pcVar12 == -0x77 || (*pcVar12 == -0x7a))) {
    pcVar12 = *(char **)(pcVar12 + 0x50);
    if (pcVar12 == (char *)0x0) {
      return 0;
    }
  }
  if ((short)puVar14[8] != 0) {
    return 0;
  }
  iVar15 = *puVar14 + 1;
  puVar14 = puVar14 + (ulonglong)*puVar14 * 8 + -6;
  do {
    iVar15 = iVar15 + -1;
    if (iVar15 < 1) {
      return 0;
    }
    lVar1 = *(longlong *)puVar14;
    puVar14 = puVar14 + -8;
  } while ((*(byte *)(lVar1 + 5) & 1) == 0);
  plVar2 = (longlong *)*param_1;
  lVar1 = *plVar2;
  puVar9 = (undefined8 *)FUN_14000e500(lVar1);
  uVar10 = 2;
  if (puVar9 != (undefined8 *)0x0) {
    local_58 = 0;
    uStack_50 = 0;
    piVar11 = FUN_140061da0(plVar2,(int *)0x0,(longlong *)0x0,(longlong *)0x0,&local_58,puVar9,
                            (char *)0x0,(ulonglong *)0x0);
    uVar10 = 2;
    if (piVar11 != (int *)0x0) {
      uVar10 = *(undefined8 *)(param_2 + 0x78);
      puVar9[0xe] = *(undefined8 *)(param_2 + 0x70);
      puVar9[0xf] = uVar10;
      uVar10 = *(undefined8 *)(param_2 + 0x68);
      puVar9[0xc] = *(undefined8 *)(param_2 + 0x60);
      puVar9[0xd] = uVar10;
      uVar10 = *(undefined8 *)(param_2 + 0x58);
      puVar9[10] = *(undefined8 *)(param_2 + 0x50);
      puVar9[0xb] = uVar10;
      uVar10 = *(undefined8 *)(param_2 + 0x48);
      puVar9[8] = *(undefined8 *)(param_2 + 0x40);
      puVar9[9] = uVar10;
      uVar10 = *(undefined8 *)param_2;
      uVar3 = *(undefined8 *)(param_2 + 8);
      uVar4 = *(undefined8 *)(param_2 + 0x10);
      uVar5 = *(undefined8 *)(param_2 + 0x18);
      uVar6 = *(undefined8 *)(param_2 + 0x20);
      uVar7 = *(undefined8 *)(param_2 + 0x28);
      uVar8 = *(undefined8 *)(param_2 + 0x38);
      puVar9[6] = *(undefined8 *)(param_2 + 0x30);
      puVar9[7] = uVar8;
      puVar9[4] = uVar6;
      puVar9[5] = uVar7;
      puVar9[2] = uVar4;
      puVar9[3] = uVar5;
      *puVar9 = uVar10;
      puVar9[1] = uVar3;
      *(int **)(param_2 + 0x28) = piVar11;
      pcVar12 = (char *)FUN_140062460(lVar1,0xb3,(byte *)0x0);
      puVar13 = FUN_1400b0080(*plVar2,pcVar12);
      *(undefined8 **)(param_2 + 0x20) = puVar13;
      *param_2 = -0x77;
      param_2[0x30] = '\0';
      param_2[0x31] = '\0';
      param_2[0x32] = '\0';
      param_2[0x33] = '\0';
      param_2[0x34] = '\0';
      param_2[0x35] = '\0';
      param_2[0x36] = '\0';
      param_2[0x37] = '\0';
      puVar9[7] = 0;
      puVar9[8] = 0;
      puVar9[9] = 0;
      param_2[0x68] = '\0';
      param_2[0x69] = '\0';
      param_2[0x6a] = '\0';
      param_2[0x6b] = '\0';
      param_2[0x6c] = '\0';
      param_2[0x6d] = '\0';
      param_2[0x6e] = '\0';
      param_2[0x6f] = '\0';
      param_2[0x78] = '\0';
      param_2[0x79] = '\0';
      param_2[0x7a] = '\0';
      param_2[0x7b] = '\0';
      param_2[0x7c] = '\0';
      param_2[0x7d] = '\0';
      param_2[0x7e] = '\0';
      param_2[0x7f] = '\0';
      param_2[0x50] = '\0';
      param_2[0x51] = '\0';
      param_2[0x52] = '\0';
      param_2[0x53] = '\0';
      param_2[0x54] = '\0';
      param_2[0x55] = '\0';
      param_2[0x56] = '\0';
      param_2[0x57] = '\0';
      param_2[0x58] = '\0';
      param_2[0x59] = '\0';
      param_2[0x5a] = '\0';
      param_2[0x5b] = '\0';
      param_2[0x5c] = '\0';
      param_2[0x5d] = '\0';
      param_2[0x5e] = '\0';
      param_2[0x5f] = '\0';
      *(uint *)(param_2 + 4) = *(uint *)(param_2 + 4) & 0xfffefeff | 0x10000;
      *(undefined8 **)(puVar9[10] + 0x58) = puVar9;
      puVar9[0xc] = 0;
      uVar10 = 0;
    }
  }
  return uVar10;
}

