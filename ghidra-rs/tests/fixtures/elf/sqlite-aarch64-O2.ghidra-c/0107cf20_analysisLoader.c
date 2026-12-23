
undefined8 analysisLoader(undefined8 *param_1,undefined8 param_2,long *param_3)

{
  undefined8 uVar1;
  undefined8 uVar2;
  byte bVar3;
  undefined2 uVar4;
  ushort uVar5;
  long lVar6;
  long lVar7;
  long lVar8;
  long lVar9;
  long lVar10;
  undefined1 auStack_b0 [92];
  undefined2 local_54;
  
  if (param_3 == (long *)0x0) {
    return 0;
  }
  lVar10 = *param_3;
  if (lVar10 == 0) {
    return 0;
  }
  lVar9 = param_3[2];
  if (lVar9 == 0) {
    return 0;
  }
  uVar1 = *param_1;
  uVar2 = param_1[1];
  lVar6 = sqlite3FindTable(uVar1,lVar10,uVar2);
  if (lVar6 == 0) {
    return 0;
  }
  lVar7 = param_3[1];
  if (lVar7 != 0) {
    lVar8 = 0;
    do {
      bVar3 = *(byte *)(lVar10 + lVar8);
      if (bVar3 == *(byte *)(lVar7 + lVar8)) {
        if (bVar3 == 0) goto code_r0x0107cfb0;
      }
      else if (sqlite3UpperToLower[bVar3] != sqlite3UpperToLower[*(byte *)(lVar7 + lVar8)]) {
        lVar10 = sqlite3FindIndex(uVar1,lVar7,uVar2);
        if (lVar10 == 0) break;
        uVar5 = *(ushort *)(lVar10 + 99);
        goto LAB_0107cfec;
      }
      lVar8 = lVar8 + 1;
    } while( true );
  }
LAB_0107d03c:
  local_54 = *(undefined2 *)(lVar6 + 0x3c);
  decodeIntArray(lVar9,1,lVar6 + 0x3a,auStack_b0);
  *(undefined2 *)(lVar6 + 0x3c) = local_54;
  *(uint *)(lVar6 + 0x30) = *(uint *)(lVar6 + 0x30) | 0x10;
  return 0;
code_r0x0107cfb0:
  for (lVar10 = *(long *)(lVar6 + 0x10); lVar10 != 0; lVar10 = *(long *)(lVar10 + 0x28)) {
    uVar5 = *(ushort *)(lVar10 + 99);
    if ((uVar5 & 3) == 2) {
LAB_0107cfec:
      *(ushort *)(lVar10 + 99) = uVar5 & 0xfffb;
      decodeIntArray(lVar9,*(ushort *)(lVar10 + 0x5e) + 1,*(undefined8 *)(lVar10 + 0x10),lVar10);
      *(ushort *)(lVar10 + 99) = *(ushort *)(lVar10 + 99) | 0x80;
      if (*(long *)(lVar10 + 0x48) == 0) {
        uVar4 = **(undefined2 **)(lVar10 + 0x10);
        *(uint *)(lVar6 + 0x30) = *(uint *)(lVar6 + 0x30) | 0x10;
        *(undefined2 *)(lVar6 + 0x3a) = uVar4;
        return 0;
      }
      return 0;
    }
  }
  goto LAB_0107d03c;
}

