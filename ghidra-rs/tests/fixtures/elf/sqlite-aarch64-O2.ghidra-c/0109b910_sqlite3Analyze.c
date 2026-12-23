
void sqlite3Analyze(long *param_1,undefined8 *param_2,undefined8 *param_3)

{
  bool bVar1;
  byte bVar2;
  uint uVar3;
  uint uVar4;
  int iVar5;
  ____u8 dest;
  undefined8 *puVar6;
  long lVar7;
  long *plVar8;
  undefined4 *puVar9;
  undefined1 *puVar10;
  ulong uVar11;
  long lVar12;
  byte bVar13;
  long lVar14;
  ulong uVar15;
  undefined8 uVar16;
  long lVar17;
  ____const_u8 src;
  
  lVar14 = *param_1;
  if (*(char *)(lVar14 + 0xc5) == '\0') {
    uVar4 = *(uint *)(lVar14 + 0x2c);
    lVar7 = *(long *)(*(long *)(lVar14 + 0x20) + 0x18);
    *(undefined1 *)(lVar14 + 0x60) = *(undefined1 *)(lVar7 + 0x71);
    if (((*(byte *)(lVar7 + 0x72) & 1) == 0) &&
       (iVar5 = sqlite3InitOne(lVar14,0,param_1 + 1,0), iVar5 != 0)) {
LAB_0109b9f8:
      *(int *)(param_1 + 3) = iVar5;
      *(int *)(param_1 + 6) = (int)param_1[6] + 1;
      return;
    }
    uVar3 = *(uint *)(lVar14 + 0x28);
    if (1 < (int)uVar3) {
      lVar7 = (ulong)uVar3 * 0x20 + -8;
      uVar15 = (ulong)uVar3;
      do {
        if (((*(ushort *)(*(long *)(*(long *)(lVar14 + 0x20) + lVar7) + 0x72) & 1) == 0) &&
           (iVar5 = sqlite3InitOne(lVar14,(int)uVar15 + -1,param_1 + 1,0), iVar5 != 0))
        goto LAB_0109b9f8;
        lVar7 = lVar7 + -0x20;
        bVar1 = 2 < uVar15;
        uVar15 = uVar15 - 1;
      } while (bVar1);
    }
    if ((uVar4 & 1) == 0) {
      *(uint *)(lVar14 + 0x2c) = *(uint *)(lVar14 + 0x2c) & 0xfffffffe;
    }
    if (*(char *)(lVar14 + 0x6b) != '\0') {
      *(uint *)(lVar14 + 0x2c) = *(uint *)(lVar14 + 0x2c) | 0x10;
    }
  }
  if (param_2 == (undefined8 *)0x0) {
    if ((0 < *(int *)(lVar14 + 0x28)) && (analyzeDatabase(param_1,0), 2 < *(int *)(lVar14 + 0x28)))
    {
      iVar5 = 2;
      do {
        analyzeDatabase(param_1,iVar5);
        iVar5 = iVar5 + 1;
      } while (iVar5 < *(int *)(lVar14 + 0x28));
    }
    goto LAB_0109bd9c;
  }
  if (*(int *)(param_3 + 1) == 0) {
    iVar5 = sqlite3FindDb(lVar14,param_2);
    if (-1 < iVar5) {
      analyzeDatabase(param_1,iVar5);
      goto LAB_0109bd9c;
    }
    if (*(int *)(param_3 + 1) != 0) goto LAB_0109b950;
    uVar16 = 0;
  }
  else {
LAB_0109b950:
    if (*(char *)(*param_1 + 0xc5) != '\0') {
      sqlite3ErrorMsg(param_1,"corrupt database");
      goto LAB_0109bd9c;
    }
    uVar4 = sqlite3FindDb(*param_1,param_2);
    if ((int)uVar4 < 0) {
      sqlite3ErrorMsg(param_1,"unknown database %T",param_2);
      goto LAB_0109bd9c;
    }
    if (*(int *)(param_3 + 1) == 0) {
      uVar16 = 0;
    }
    else {
      uVar16 = *(undefined8 *)(*(long *)(lVar14 + 0x20) + (ulong)uVar4 * 0x20);
    }
    param_2 = param_3;
  }
  src = (____const_u8)*param_2;
  if (src == (____const_u8)0x0) goto LAB_0109bd9c;
  uVar15 = (ulong)*(uint *)(param_2 + 1);
  dest = (____u8)sqlite3DbMallocRawNN(lVar14,uVar15 + 1);
  if (dest == (____u8)0x0) goto LAB_0109bd9c;
  memcpyFast(dest,src,uVar15);
  dest[uVar15] = 0;
  bVar13 = *dest;
  if ((char)sqlite3CtypeMap[bVar13] < '\0') {
    uVar15 = 0;
    bVar2 = 0x5d;
    if (bVar13 != 0x5b) {
      bVar2 = bVar13;
    }
    uVar11 = 1;
    while( true ) {
      bVar13 = dest[(int)uVar11];
      if ((dest[(int)uVar11] == bVar2) &&
         (uVar11 = (long)(int)uVar11 + 1, bVar13 = bVar2, dest[uVar11] != bVar2)) break;
      dest[uVar15] = bVar13;
      uVar15 = uVar15 + 1;
      uVar11 = (ulong)((int)uVar11 + 1);
    }
    dest[uVar15 & 0xffffffff] = 0;
  }
  puVar6 = (undefined8 *)sqlite3FindIndex(lVar14,dest,uVar16);
  if (puVar6 == (undefined8 *)0x0) {
    lVar7 = sqlite3LocateTable(param_1,0,dest,uVar16);
    if (lVar7 != 0) {
      analyzeTable(param_1,lVar7,0);
    }
  }
  else {
    lVar17 = puVar6[3];
    lVar7 = *(long *)(lVar17 + 0x60);
    if (lVar7 == 0) {
      uVar4 = 0xffff8000;
    }
    else {
      uVar4 = 0xffffffff;
      plVar8 = (long *)(*(long *)(*param_1 + 0x20) + 0x18);
      do {
        lVar12 = *plVar8;
        uVar4 = uVar4 + 1;
        plVar8 = plVar8 + 4;
      } while (lVar12 != lVar7);
    }
    uVar3 = 1 << (ulong)(uVar4 & 0x1f);
    plVar8 = param_1;
    if ((long *)param_1[0x14] != (long *)0x0) {
      plVar8 = (long *)param_1[0x14];
    }
    if (((*(uint *)((long)plVar8 + 0x74) & uVar3) == 0) &&
       (*(uint *)((long)plVar8 + 0x74) = *(uint *)((long)plVar8 + 0x74) | uVar3, uVar4 == 1)) {
      sqlite3OpenTempDatabase(plVar8);
    }
    iVar5 = *(int *)((long)param_1 + 0x34);
    uVar16 = *puVar6;
    *(uint *)(plVar8 + 0xe) = *(uint *)(plVar8 + 0xe) | uVar3;
    *(int *)((long)param_1 + 0x34) = iVar5 + 3;
    openStatTable(param_1,uVar4,iVar5,uVar16,&DAT_010010b8);
    analyzeOneTable(param_1,lVar17,puVar6,iVar5,(int)param_1[7] + 1,
                    *(undefined4 *)((long)param_1 + 0x34));
    lVar7 = param_1[2];
    if (lVar7 == 0) {
      if ((param_1[0x14] == 0) && ((*(byte *)(*param_1 + 0x5c) >> 3 & 1) == 0)) {
        *(undefined1 *)((long)param_1 + 0x23) = 1;
      }
      lVar7 = sqlite3VdbeCreate(param_1);
      if (lVar7 == 0) goto LAB_0109bcf8;
    }
    iVar5 = *(int *)(lVar7 + 0x98);
    if (iVar5 < *(int *)(lVar7 + 0x9c)) {
      puVar9 = (undefined4 *)(*(long *)(lVar7 + 0x90) + (long)iVar5 * 0x18);
      *(int *)(lVar7 + 0x98) = iVar5 + 1;
      *puVar9 = 0x94;
      puVar9[1] = uVar4;
      *(undefined8 *)(puVar9 + 2) = 0;
      *(undefined8 *)(puVar9 + 4) = 0;
    }
    else {
      growOp3(lVar7,0x94,uVar4,0,0);
    }
  }
LAB_0109bcf8:
  if (*(long *)(lVar14 + 0x2f8) != 0) {
    measureAllocationSize(lVar14,dest);
    goto LAB_0109bd9c;
  }
  if (dest < *(____u8 *)(lVar14 + 0x1e8)) {
    if (dest < *(____u8 *)(lVar14 + 0x1d8)) {
      if (dest < *(____u8 *)(lVar14 + 0x1e0)) goto LAB_0109bd34;
      uVar16 = *(undefined8 *)(lVar14 + 0x1c0);
      *(____u8 *)(lVar14 + 0x1c0) = dest;
    }
    else {
      uVar16 = *(undefined8 *)(lVar14 + 0x1d0);
      *(____u8 *)(lVar14 + 0x1d0) = dest;
    }
    *(undefined8 *)dest = uVar16;
  }
  else {
LAB_0109bd34:
    if (sqlite3Config != 0) {
      iVar5 = (*DAT_01118580)(dest);
      sqlite3Stat = sqlite3Stat - iVar5;
      DAT_0111a540 = DAT_0111a540 + -1;
    }
    (*DAT_01118570)(dest);
  }
LAB_0109bd9c:
  if (*(char *)(lVar14 + 0x6c) == '\0') {
    lVar14 = param_1[2];
    if (lVar14 == 0) {
      if ((param_1[0x14] == 0) && ((*(byte *)(*param_1 + 0x5c) >> 3 & 1) == 0)) {
        *(undefined1 *)((long)param_1 + 0x23) = 1;
      }
      lVar14 = sqlite3VdbeCreate(param_1);
      if (lVar14 == 0) {
        return;
      }
    }
    iVar5 = *(int *)(lVar14 + 0x98);
    if (*(int *)(lVar14 + 0x9c) <= iVar5) {
      growOp3(lVar14,0xa4,0,0,0);
      return;
    }
    puVar10 = (undefined1 *)(*(long *)(lVar14 + 0x90) + (long)iVar5 * 0x18);
    *(int *)(lVar14 + 0x98) = iVar5 + 1;
    *puVar10 = 0xa4;
    *(undefined8 *)(puVar10 + 9) = 0;
    *(undefined8 *)(puVar10 + 1) = 0;
    *(undefined8 *)(puVar10 + 0x10) = 0;
  }
  return;
}

