
undefined8
createCollation(long param_1,byte *param_2,byte param_3,undefined8 param_4,undefined8 param_5,
               undefined8 param_6)

{
  uint uVar1;
  uint uVar2;
  byte bVar3;
  uint uVar4;
  byte bVar5;
  long lVar6;
  undefined1 *puVar7;
  uint *puVar8;
  uint *puVar9;
  uint uVar10;
  ulong uVar11;
  byte *pbVar12;
  byte *pbVar13;
  undefined8 uVar14;
  long lVar15;
  
  uVar10 = (uint)param_3;
  uVar1 = 2;
  if (uVar10 != 8 && uVar10 != 4) {
    uVar1 = uVar10;
  }
  if (uVar1 - 4 < 0xfffffffd) {
    sqlite3_log(0x15,"%s at line %d of [%.10s]","misuse",0x2952c,&DAT_01004379);
    return 0x15;
  }
  if (param_2 != (byte *)0x0) {
    puVar8 = (uint *)(param_1 + 0x260);
    if (*(long *)(param_1 + 0x270) == 0) {
      uVar10 = *(uint *)(param_1 + 0x264);
    }
    else {
      bVar5 = *param_2;
      if (bVar5 == 0) {
        uVar10 = 0;
      }
      else {
        uVar10 = 0;
        pbVar13 = param_2;
        do {
          pbVar13 = pbVar13 + 1;
          uVar11 = (ulong)bVar5;
          bVar5 = *pbVar13;
          uVar10 = (uVar10 + (byte)sqlite3UpperToLower[uVar11]) * -0x61c8864f;
        } while (bVar5 != 0);
      }
      uVar2 = *puVar8;
      uVar4 = 0;
      if (uVar2 != 0) {
        uVar4 = uVar10 / uVar2;
      }
      puVar8 = (uint *)(*(long *)(param_1 + 0x270) + (ulong)(uVar10 - uVar4 * uVar2) * 0x10);
      uVar10 = *puVar8;
    }
    if (uVar10 != 0) {
      puVar7 = (undefined1 *)(puVar8 + 2);
LAB_01047d24:
      puVar7 = *(undefined1 **)puVar7;
      uVar10 = uVar10 - 1;
      pbVar13 = *(byte **)((long)puVar7 + 0x18);
      pbVar12 = param_2;
      do {
        bVar5 = *pbVar13;
        if (bVar5 == *pbVar12) {
          if (bVar5 == 0) goto LAB_01047cb8;
        }
        else if (sqlite3UpperToLower[bVar5] != sqlite3UpperToLower[*pbVar12]) goto LAB_01047d68;
        pbVar13 = pbVar13 + 1;
        pbVar12 = pbVar12 + 1;
      } while( true );
    }
    puVar7 = findElementWithHash_nullElement;
    goto LAB_01047cb8;
  }
  lVar15 = *(long *)(param_1 + 0x10);
joined_r0x01047ccc:
  if ((lVar15 != 0) && (*(long *)(lVar15 + 0x18) != 0)) {
    if (*(int *)(param_1 + 0xd0) != 0) {
      sqlite3ErrorWithMsg(param_1,5,
                          "unable to delete/modify collation sequence due to active statements");
      return 5;
    }
    for (lVar6 = *(long *)(param_1 + 8); lVar6 != 0; lVar6 = *(long *)(lVar6 + 0x10)) {
      *(ushort *)(lVar6 + 0xce) = *(ushort *)(lVar6 + 0xce) & 0xfffc | 1;
    }
    bVar5 = *(byte *)(lVar15 + 8);
    if (uVar1 == (bVar5 & 0xfffffff7)) {
      puVar8 = (uint *)(param_1 + 0x260);
      if (*(long *)(param_1 + 0x270) == 0) {
        puVar9 = (uint *)(param_1 + 0x264);
      }
      else {
        bVar3 = *param_2;
        if (bVar3 == 0) {
          uVar10 = 0;
        }
        else {
          uVar10 = 0;
          pbVar13 = param_2;
          do {
            pbVar13 = pbVar13 + 1;
            uVar11 = (ulong)bVar3;
            bVar3 = *pbVar13;
            uVar10 = (uVar10 + (byte)sqlite3UpperToLower[uVar11]) * -0x61c8864f;
          } while (bVar3 != 0);
        }
        uVar2 = *puVar8;
        uVar4 = 0;
        if (uVar2 != 0) {
          uVar4 = uVar10 / uVar2;
        }
        puVar8 = (uint *)(*(long *)(param_1 + 0x270) + (ulong)(uVar10 - uVar4 * uVar2) * 0x10);
        puVar9 = puVar8;
      }
      uVar10 = *puVar9;
      if (uVar10 != 0) {
        puVar7 = (undefined1 *)(puVar8 + 2);
LAB_01047e24:
        puVar7 = *(undefined1 **)puVar7;
        uVar10 = uVar10 - 1;
        pbVar13 = *(byte **)((long)puVar7 + 0x18);
        pbVar12 = param_2;
        do {
          bVar3 = *pbVar13;
          if (bVar3 == *pbVar12) {
            if (bVar3 == 0) goto LAB_01047e7c;
          }
          else if (sqlite3UpperToLower[bVar3] != sqlite3UpperToLower[*pbVar12]) goto LAB_01047e68;
          pbVar13 = pbVar13 + 1;
          pbVar12 = pbVar12 + 1;
        } while( true );
      }
      puVar7 = findElementWithHash_nullElement;
LAB_01047e7c:
      lVar6 = *(long *)((long)puVar7 + 0x10);
      if ((uint)*(byte *)(lVar6 + 8) == (uint)bVar5) {
        if (*(code **)(lVar6 + 0x20) != (code *)0x0) {
          (**(code **)(lVar6 + 0x20))(*(undefined8 *)(lVar6 + 0x10));
          bVar5 = *(byte *)(lVar15 + 8);
        }
        *(undefined8 *)(lVar6 + 0x18) = 0;
      }
      if (*(byte *)(lVar6 + 0x30) == bVar5) {
        if (*(code **)(lVar6 + 0x48) != (code *)0x0) {
          (**(code **)(lVar6 + 0x48))(*(undefined8 *)(lVar6 + 0x38));
          bVar5 = *(byte *)(lVar15 + 8);
        }
        *(undefined8 *)(lVar6 + 0x40) = 0;
      }
      if (*(byte *)(lVar6 + 0x58) == bVar5) {
        if (*(code **)(lVar6 + 0x70) != (code *)0x0) {
          (**(code **)(lVar6 + 0x70))(*(undefined8 *)(lVar6 + 0x60));
        }
        *(undefined8 *)(lVar6 + 0x68) = 0;
      }
    }
  }
LAB_01047f0c:
  lVar15 = sqlite3FindCollSeq(param_1,uVar1,param_2,1);
  if (lVar15 == 0) {
    uVar14 = 7;
  }
  else {
    lVar6 = *(long *)(param_1 + 0x188);
    *(undefined8 *)(lVar15 + 0x10) = param_4;
    *(undefined8 *)(lVar15 + 0x18) = param_5;
    *(undefined8 *)(lVar15 + 0x20) = param_6;
    *(byte *)(lVar15 + 8) = (byte)uVar1 | param_3 & 8;
    *(undefined4 *)(param_1 + 0x50) = 0;
    if (lVar6 != 0) {
      sqlite3ErrorFinish(param_1,0);
    }
    uVar14 = 0;
  }
  return uVar14;
LAB_01047d68:
  if (uVar10 == 0) goto code_r0x01047d6c;
  goto LAB_01047d24;
code_r0x01047d6c:
  puVar7 = findElementWithHash_nullElement;
LAB_01047cb8:
  if (*(long *)((long)puVar7 + 0x10) == 0) goto LAB_01047f0c;
  lVar15 = *(long *)((long)puVar7 + 0x10) + (ulong)uVar1 * 0x28 + -0x28;
  goto joined_r0x01047ccc;
LAB_01047e68:
  if (uVar10 == 0) goto code_r0x01047e6c;
  goto LAB_01047e24;
code_r0x01047e6c:
  puVar7 = findElementWithHash_nullElement;
  goto LAB_01047e7c;
}

