
uchar * __cdecl __memcpy_chk(uchar *param_1,uchar *param_2,uint param_3,uint param_4)

{
  uchar *puVar1;
  uchar *puVar2;
  uchar uVar3;
  uchar uVar4;
  undefined4 uVar5;
  code *pcVar6;
  undefined4 uVar7;
  undefined4 uVar8;
  undefined4 uVar9;
  undefined4 uVar10;
  undefined4 uVar11;
  undefined4 uVar12;
  undefined4 uVar13;
  undefined4 uVar14;
  undefined4 uVar15;
  undefined4 uVar16;
  uint uVar17;
  int iVar18;
  
  if (param_4 < param_3) {
                    /* WARNING: Does not return */
    pcVar6 = (code *)invalidInstructionException();
    (*pcVar6)();
  }
  if (param_3 < 0x10) {
    if (param_3 < 4) {
      if (param_3 != 0) {
        uVar3 = param_2[param_3 >> 1];
        uVar4 = param_2[param_3 - 1];
        *param_1 = *param_2;
        param_1[param_3 >> 1] = uVar3;
        param_1[param_3 - 1] = uVar4;
      }
    }
    else {
      uVar17 = param_3 >> 1 & 4;
      *(undefined4 *)param_1 = *(undefined4 *)param_2;
      *(undefined4 *)(param_1 + uVar17) = *(undefined4 *)(param_2 + uVar17);
      iVar18 = (param_3 - 4) - uVar17;
      uVar5 = *(undefined4 *)(param_2 + (param_3 - 4));
      *(undefined4 *)(param_1 + iVar18) = *(undefined4 *)(param_2 + iVar18);
      *(undefined4 *)(param_1 + (param_3 - 4)) = uVar5;
    }
  }
  else {
    if (param_3 < 0x40) {
      uVar5 = *(undefined4 *)(param_2 + 4);
      uVar7 = *(undefined4 *)(param_2 + 8);
      uVar8 = *(undefined4 *)(param_2 + 0xc);
      uVar17 = param_3 >> 1 & 0x10;
      iVar18 = (param_3 - 0x10) - uVar17;
      puVar1 = param_2 + uVar17;
      uVar9 = *(undefined4 *)puVar1;
      uVar10 = *(undefined4 *)(puVar1 + 4);
      uVar11 = *(undefined4 *)(puVar1 + 8);
      uVar12 = *(undefined4 *)(puVar1 + 0xc);
      puVar1 = param_2 + iVar18;
      uVar13 = *(undefined4 *)puVar1;
      uVar14 = *(undefined4 *)(puVar1 + 4);
      uVar15 = *(undefined4 *)(puVar1 + 8);
      uVar16 = *(undefined4 *)(puVar1 + 0xc);
      *(undefined4 *)param_1 = *(undefined4 *)param_2;
      *(undefined4 *)(param_1 + 4) = uVar5;
      *(undefined4 *)(param_1 + 8) = uVar7;
      *(undefined4 *)(param_1 + 0xc) = uVar8;
      puVar1 = param_1 + uVar17;
      *(undefined4 *)puVar1 = uVar9;
      *(undefined4 *)(puVar1 + 4) = uVar10;
      *(undefined4 *)(puVar1 + 8) = uVar11;
      *(undefined4 *)(puVar1 + 0xc) = uVar12;
      puVar1 = param_1 + iVar18;
      *(undefined4 *)puVar1 = uVar13;
      *(undefined4 *)(puVar1 + 4) = uVar14;
      *(undefined4 *)(puVar1 + 8) = uVar15;
      *(undefined4 *)(puVar1 + 0xc) = uVar16;
    }
    else {
      uVar5 = *(undefined4 *)(param_2 + 4);
      uVar7 = *(undefined4 *)(param_2 + 8);
      uVar8 = *(undefined4 *)(param_2 + 0xc);
      iVar18 = 0x10 - ((uint)param_2 & 0xf);
      uVar17 = param_3 - iVar18 >> 4;
      *(undefined4 *)param_1 = *(undefined4 *)param_2;
      *(undefined4 *)(param_1 + 4) = uVar5;
      *(undefined4 *)(param_1 + 8) = uVar7;
      *(undefined4 *)(param_1 + 0xc) = uVar8;
      do {
        puVar1 = param_2 + iVar18;
        uVar5 = *(undefined4 *)(puVar1 + 4);
        uVar7 = *(undefined4 *)(puVar1 + 8);
        uVar8 = *(undefined4 *)(puVar1 + 0xc);
        puVar2 = param_1 + iVar18;
        *(undefined4 *)puVar2 = *(undefined4 *)puVar1;
        *(undefined4 *)(puVar2 + 4) = uVar5;
        *(undefined4 *)(puVar2 + 8) = uVar7;
        *(undefined4 *)(puVar2 + 0xc) = uVar8;
        iVar18 = iVar18 + 0x10;
        uVar17 = uVar17 - 1;
      } while (uVar17 != 0);
    }
    puVar1 = param_2 + (param_3 - 0x10);
    uVar5 = *(undefined4 *)(puVar1 + 4);
    uVar7 = *(undefined4 *)(puVar1 + 8);
    uVar8 = *(undefined4 *)(puVar1 + 0xc);
    puVar2 = param_1 + (param_3 - 0x10);
    *(undefined4 *)puVar2 = *(undefined4 *)puVar1;
    *(undefined4 *)(puVar2 + 4) = uVar5;
    *(undefined4 *)(puVar2 + 8) = uVar7;
    *(undefined4 *)(puVar2 + 0xc) = uVar8;
  }
  return param_1;
}

