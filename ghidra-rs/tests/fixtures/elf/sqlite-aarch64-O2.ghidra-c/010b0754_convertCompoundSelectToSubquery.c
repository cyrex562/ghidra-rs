
undefined8 convertCompoundSelectToSubquery(undefined8 *param_1,char *param_2)

{
  uint uVar1;
  undefined8 *puVar2;
  int iVar3;
  uint *puVar4;
  char *pcVar5;
  long lVar6;
  undefined8 uVar7;
  undefined8 uVar8;
  undefined8 uVar9;
  undefined8 uVar10;
  undefined8 uVar11;
  undefined8 uVar12;
  undefined8 uVar13;
  undefined8 uVar14;
  undefined8 local_50;
  undefined8 uStack_48;
  
  if ((*(long *)(param_2 + 0x50) != 0) &&
     (puVar4 = *(uint **)(param_2 + 0x48), puVar4 != (uint *)0x0)) {
    pcVar5 = param_2;
    do {
      if ((*pcVar5 != -0x77) && (*pcVar5 != -0x7a)) {
        if ((short)puVar4[7] != 0) {
          return 0;
        }
        iVar3 = *puVar4 + 1;
        puVar4 = puVar4 + (ulong)*puVar4 * 6 + -4;
        do {
          iVar3 = iVar3 + -1;
          if (iVar3 < 1) {
            return 0;
          }
          lVar6 = *(long *)puVar4;
          puVar4 = puVar4 + -6;
        } while ((*(byte *)(lVar6 + 5) & 1) == 0);
        param_1 = (undefined8 *)*param_1;
        uVar7 = *param_1;
        puVar2 = (undefined8 *)sqlite3DbMallocZero(uVar7,0x80);
        if (puVar2 != (undefined8 *)0x0) {
          local_50 = 0;
          uStack_48 = 0;
          lVar6 = sqlite3SrcListAppendFromTerm(param_1,0,0,0,&local_50,puVar2,0,0);
          if (lVar6 != 0) {
            uVar10 = *(undefined8 *)(param_2 + 0x20);
            uVar9 = *(undefined8 *)(param_2 + 0x38);
            uVar8 = *(undefined8 *)(param_2 + 0x30);
            uVar12 = *(undefined8 *)(param_2 + 8);
            uVar11 = *(undefined8 *)param_2;
            uVar14 = *(undefined8 *)(param_2 + 0x18);
            uVar13 = *(undefined8 *)(param_2 + 0x10);
            puVar2[5] = *(undefined8 *)(param_2 + 0x28);
            puVar2[4] = uVar10;
            puVar2[7] = uVar9;
            puVar2[6] = uVar8;
            puVar2[1] = uVar12;
            *puVar2 = uVar11;
            puVar2[3] = uVar14;
            puVar2[2] = uVar13;
            uVar10 = *(undefined8 *)(param_2 + 0x60);
            uVar9 = *(undefined8 *)(param_2 + 0x78);
            uVar8 = *(undefined8 *)(param_2 + 0x70);
            uVar12 = *(undefined8 *)(param_2 + 0x48);
            uVar11 = *(undefined8 *)(param_2 + 0x40);
            uVar14 = *(undefined8 *)(param_2 + 0x58);
            uVar13 = *(undefined8 *)(param_2 + 0x50);
            puVar2[0xd] = *(undefined8 *)(param_2 + 0x68);
            puVar2[0xc] = uVar10;
            puVar2[0xf] = uVar9;
            puVar2[0xe] = uVar8;
            puVar2[9] = uVar12;
            puVar2[8] = uVar11;
            puVar2[0xb] = uVar14;
            puVar2[10] = uVar13;
            *(long *)(param_2 + 0x28) = lVar6;
            uVar7 = sqlite3Expr(uVar7,0xb3,0);
            uVar7 = sqlite3ExprListAppendNew(*param_1,uVar7);
            param_2[0x30] = '\0';
            param_2[0x31] = '\0';
            param_2[0x32] = '\0';
            param_2[0x33] = '\0';
            param_2[0x34] = '\0';
            param_2[0x35] = '\0';
            param_2[0x36] = '\0';
            param_2[0x37] = '\0';
            *(undefined8 *)(param_2 + 0x20) = uVar7;
            *param_2 = -0x77;
            puVar2[7] = 0;
            puVar2[8] = 0;
            puVar2[9] = 0;
            uVar1 = *(uint *)(param_2 + 4);
            *(long *)(param_2 + 0x50) = 0;
            param_2[0x58] = '\0';
            param_2[0x59] = '\0';
            param_2[0x5a] = '\0';
            param_2[0x5b] = '\0';
            param_2[0x5c] = '\0';
            param_2[0x5d] = '\0';
            param_2[0x5e] = '\0';
            param_2[0x5f] = '\0';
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
            puVar2[0xc] = 0;
            *(uint *)(param_2 + 4) = uVar1 & 0xfffffeff | 0x10000;
            *(undefined8 **)(puVar2[10] + 0x58) = puVar2;
            return 0;
          }
        }
        return 2;
      }
      pcVar5 = *(char **)(pcVar5 + 0x50);
    } while (pcVar5 != (char *)0x0);
  }
  return 0;
}

