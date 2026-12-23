
ulong sqlite3ExprCodeTarget(long *param_1,char *param_2,uint param_3)

{
  ushort *puVar1;
  ulong uVar2;
  ushort *puVar3;
  ushort *puVar4;
  ushort *puVar5;
  ushort *puVar6;
  ushort *puVar7;
  long *plVar8;
  uint uVar9;
  char cVar10;
  int iVar11;
  char cVar12;
  byte bVar13;
  bool bVar14;
  bool bVar15;
  short sVar16;
  undefined4 uVar17;
  int iVar18;
  uint uVar19;
  undefined4 uVar20;
  int iVar21;
  int iVar22;
  int iVar23;
  uint uVar24;
  usize uVar25;
  long lVar26;
  undefined1 uVar27;
  undefined8 uVar28;
  ulong uVar29;
  undefined4 *puVar30;
  ulong uVar31;
  char *pcVar32;
  int *piVar33;
  long lVar34;
  ushort uVar35;
  undefined8 *puVar36;
  byte *pbVar37;
  ulong uVar38;
  long lVar39;
  undefined1 *puVar40;
  ulong uVar41;
  char *pcVar42;
  char *pcVar43;
  ulong uVar44;
  long lVar45;
  ushort *puVar46;
  ushort *puVar47;
  ulong uVar48;
  char cVar49;
  char cVar50;
  long *plVar51;
  c_char *s;
  char cVar52;
  uint *puVar53;
  char *pcVar54;
  uint *puVar55;
  int iVar56;
  ulong uVar57;
  long lVar58;
  short sVar59;
  short sVar60;
  short sVar61;
  short sVar62;
  short sVar64;
  short sVar65;
  undefined8 uVar63;
  short sVar66;
  uint5 uVar67;
  ushort uVar71;
  undefined1 auVar68 [16];
  undefined1 auVar69 [16];
  undefined1 auVar70 [16];
  uint7 uVar72;
  undefined1 auVar73 [16];
  undefined1 auVar74 [16];
  int local_128;
  int local_120;
  code *local_e0;
  undefined8 local_d0;
  int local_c0;
  undefined4 uStack_bc;
  undefined4 uStack_b8;
  undefined4 uStack_b4;
  code *local_b0;
  int *local_a8;
  undefined8 local_a0;
  ulong uStack_98;
  undefined8 uStack_90;
  undefined8 uStack_88;
  undefined8 local_80;
  undefined8 local_74;
  int local_6c [3];
  
  plVar51 = (long *)param_1[2];
  uVar57 = (ulong)param_3;
  local_74 = 0;
joined_r0x0109f8fc:
  if (param_2 == (char *)0x0) goto switchD_0109f928_caseD_15;
  cVar52 = *param_2;
  switch(cVar52) {
  case '\x13':
  case 'q':
    uVar17 = sqlite3ExprCodeTemp(param_1,*(undefined8 *)(param_2 + 0x10),(long)&local_74 + 4);
    iVar18 = (int)plVar51[0x13];
    if (iVar18 < *(int *)((long)plVar51 + 0x9c)) {
      pcVar32 = (char *)(plVar51[0x12] + (long)iVar18 * 0x18);
      *(int *)(plVar51 + 0x13) = iVar18 + 1;
      *pcVar32 = cVar52;
      pcVar32[2] = '\0';
      pcVar32[3] = '\0';
      *(undefined4 *)(pcVar32 + 4) = uVar17;
      *(uint *)(pcVar32 + 8) = param_3;
      pcVar32[0xc] = '\0';
      pcVar32[0xd] = '\0';
      pcVar32[0xe] = '\0';
      pcVar32[0xf] = '\0';
      goto LAB_0109fa3c;
    }
    goto LAB_010a04e0;
  case '\x14':
  case -0x77:
    if (*(char *)(*param_1 + 99) != '\0') {
      return 0;
    }
    if (((cVar52 != -0x77) || (((byte)param_2[5] >> 3 & 1) == 0)) ||
       (**(int **)(*(long *)(param_2 + 0x20) + 0x20) == 1)) {
      uVar57 = sqlite3CodeSubselect(param_1);
      return uVar57;
    }
    if ((int)param_1[6] == 0) {
      sqlite3ErrorMsg(param_1,"sub-select returns %d columns - expected %d",
                      **(int **)(*(long *)(param_2 + 0x20) + 0x20),1);
    }
    break;
  default:
    goto switchD_0109f928_caseD_15;
  case '$':
    uVar19 = sqlite3ExprCodeTarget(param_1,*(undefined8 *)(param_2 + 0x10),uVar57);
    if (uVar19 != param_3) {
      sqlite3VdbeAddOp2(plVar51,0x4f,uVar19,uVar57);
    }
    pbVar37 = *(byte **)(param_2 + 8);
    bVar13 = *pbVar37;
    if (bVar13 == 0) {
      uVar41 = 0x43;
      goto LAB_010a08cc;
    }
    uVar19 = 0;
    uVar41 = 0x43;
    goto LAB_0109ffc4;
  case '+':
  case ',':
  case 'f':
  case 'g':
  case 'h':
  case 'i':
  case 'j':
  case 'k':
  case 'l':
  case 'm':
  case 'n':
  case 'o':
    uVar17 = sqlite3ExprCodeTemp(param_1,*(undefined8 *)(param_2 + 0x10),(long)&local_74 + 4);
    uVar20 = sqlite3ExprCodeTemp(param_1,*(undefined8 *)(param_2 + 0x18),&local_74);
    iVar18 = (int)plVar51[0x13];
    if (iVar18 < *(int *)((long)plVar51 + 0x9c)) {
      pcVar32 = (char *)(plVar51[0x12] + (long)iVar18 * 0x18);
      *(int *)(plVar51 + 0x13) = iVar18 + 1;
      *pcVar32 = cVar52;
      pcVar32[2] = '\0';
      pcVar32[3] = '\0';
      *(undefined4 *)(pcVar32 + 4) = uVar20;
      *(undefined4 *)(pcVar32 + 8) = uVar17;
      *(uint *)(pcVar32 + 0xc) = param_3;
LAB_0109fa3c:
      pcVar32[0x10] = '\0';
      pcVar32[0x11] = '\0';
      pcVar32[0x12] = '\0';
      pcVar32[0x13] = '\0';
      pcVar32[0x14] = '\0';
      pcVar32[0x15] = '\0';
      pcVar32[0x16] = '\0';
      pcVar32[0x17] = '\0';
      pcVar32[1] = '\0';
    }
    else {
      growOp3(plVar51,cVar52,uVar20,uVar17,uVar57);
    }
    break;
  case '-':
  case -0x56:
    bVar15 = cVar52 == '-';
    bVar14 = false;
    cVar52 = '4';
    if (bVar15) {
      cVar52 = '5';
    }
    bVar15 = true;
    local_d0 = 0x80;
    goto LAB_0109fa90;
  case '0':
    exprCodeBetween(param_1,param_2,uVar57,0,0);
    return uVar57;
  case '1':
    iVar56 = *(int *)((long)param_1 + 0x44);
    *(int *)((long)param_1 + 0x44) = iVar56 + -2;
    iVar18 = (int)plVar51[0x13];
    if (iVar18 < *(int *)((long)plVar51 + 0x9c)) {
      puVar36 = (undefined8 *)(plVar51[0x12] + (long)iVar18 * 0x18);
      *(int *)(plVar51 + 0x13) = iVar18 + 1;
      *puVar36 = 0x49;
      *(uint *)(puVar36 + 1) = param_3;
      *(undefined4 *)((long)puVar36 + 0xc) = 0;
      puVar36[2] = 0;
    }
    else {
      growOp3(plVar51,0x49,0,uVar57,0);
    }
    sqlite3ExprCodeIN(param_1,param_2,iVar56 + -1,iVar56 + -2);
    iVar18 = (int)plVar51[0x13];
    if (iVar18 < *(int *)((long)plVar51 + 0x9c)) {
      puVar36 = (undefined8 *)(plVar51[0x12] + (long)iVar18 * 0x18);
      *(int *)(plVar51 + 0x13) = iVar18 + 1;
      *puVar36 = 0x100000046;
      *(uint *)(puVar36 + 1) = param_3;
      *(undefined4 *)((long)puVar36 + 0xc) = 0;
      puVar36[2] = 0;
    }
    else {
      growOp3(plVar51,0x46,1,uVar57,0);
    }
    lVar39 = plVar51[3];
    if (*(int *)(lVar39 + 0x44) + *(int *)(lVar39 + 0x48) < 0) {
      resizeResolveLabel(lVar39,plVar51,-iVar56);
      iVar18 = (int)plVar51[0x13];
    }
    else {
      iVar18 = (int)plVar51[0x13];
      *(int *)(*(long *)(lVar39 + 0x50) + (long)-iVar56 * 4) = iVar18;
    }
    if (iVar18 < *(int *)((long)plVar51 + 0x9c)) {
      puVar30 = (undefined4 *)(plVar51[0x12] + (long)iVar18 * 0x18);
      *(int *)(plVar51 + 0x13) = iVar18 + 1;
      *puVar30 = 0x54;
      puVar30[1] = param_3;
      *(undefined8 *)(puVar30 + 2) = 0;
      *(undefined8 *)(puVar30 + 4) = 0;
    }
    else {
      growOp3(plVar51,0x54,uVar57,0,0);
    }
    lVar39 = plVar51[3];
    if (*(int *)(lVar39 + 0x44) + *(int *)(lVar39 + 0x48) < 0) {
      resizeResolveLabel(lVar39,plVar51);
      return uVar57;
    }
    *(int *)(*(long *)(lVar39 + 0x50) + (long)(1 - iVar56) * 4) = (int)plVar51[0x13];
    return uVar57;
  case '2':
  case '3':
    iVar18 = (int)plVar51[0x13];
    if (iVar18 < *(int *)((long)plVar51 + 0x9c)) {
      puVar36 = (undefined8 *)(plVar51[0x12] + (long)iVar18 * 0x18);
      *(int *)(plVar51 + 0x13) = iVar18 + 1;
      *puVar36 = 0x100000046;
      *(uint *)(puVar36 + 1) = param_3;
      *(undefined4 *)((long)puVar36 + 0xc) = 0;
      puVar36[2] = 0;
    }
    else {
      growOp3(plVar51,0x46,1,uVar57,0);
    }
    uVar17 = sqlite3ExprCodeTemp(param_1,*(undefined8 *)(param_2 + 0x10),(long)&local_74 + 4);
    iVar18 = (int)plVar51[0x13];
    if (iVar18 < *(int *)((long)plVar51 + 0x9c)) {
      pcVar32 = (char *)(plVar51[0x12] + (long)iVar18 * 0x18);
      *(int *)(plVar51 + 0x13) = iVar18 + 1;
      *pcVar32 = cVar52;
      pcVar32[2] = '\0';
      pcVar32[3] = '\0';
      *(undefined4 *)(pcVar32 + 4) = uVar17;
      pcVar32[1] = '\0';
      pcVar32[8] = '\0';
      pcVar32[9] = '\0';
      pcVar32[10] = '\0';
      pcVar32[0xb] = '\0';
      pcVar32[0xc] = '\0';
      pcVar32[0xd] = '\0';
      pcVar32[0xe] = '\0';
      pcVar32[0xf] = '\0';
      pcVar32[0x10] = '\0';
      pcVar32[0x11] = '\0';
      pcVar32[0x12] = '\0';
      pcVar32[0x13] = '\0';
      pcVar32[0x14] = '\0';
      pcVar32[0x15] = '\0';
      pcVar32[0x16] = '\0';
      pcVar32[0x17] = '\0';
    }
    else {
      iVar18 = growOp3(plVar51,cVar52,uVar17,0,0);
    }
    iVar56 = (int)plVar51[0x13];
    if (iVar56 < *(int *)((long)plVar51 + 0x9c)) {
      puVar36 = (undefined8 *)(plVar51[0x12] + (long)iVar56 * 0x18);
      *(int *)(plVar51 + 0x13) = iVar56 + 1;
      *puVar36 = 0x46;
      *(uint *)(puVar36 + 1) = param_3;
      *(undefined4 *)((long)puVar36 + 0xc) = 0;
      puVar36[2] = 0;
    }
    else {
      growOp3(plVar51,0x46,0,uVar57,0);
    }
    iVar56 = (int)plVar51[0x13];
    if (*(char *)(*plVar51 + 99) == '\0') {
      iVar23 = iVar56 + -1;
      if (-1 < iVar18) {
        iVar23 = iVar18;
      }
      *(int *)(plVar51[0x12] + (long)iVar23 * 0x18 + 8) = iVar56;
    }
    else {
      DAT_0111a8a0 = iVar56;
    }
    break;
  case '4':
  case '5':
  case '6':
  case '7':
  case '8':
  case '9':
    bVar15 = false;
    local_d0 = 0;
    bVar14 = true;
LAB_0109fa90:
    pcVar32 = *(char **)(param_2 + 0x10);
    cVar49 = *pcVar32;
    cVar50 = cVar49;
    if (cVar49 == -0x51) {
      cVar50 = pcVar32[2];
    }
    pcVar42 = pcVar32;
    if (cVar50 == -0x50) {
LAB_0109fac0:
      if (1 < **(int **)(pcVar42 + 0x20)) {
        cVar50 = cVar49;
        if (cVar49 == -0x51) {
          cVar50 = pcVar32[2];
        }
        pcVar42 = pcVar32;
        if (cVar50 == -0x50) {
LAB_0109fb64:
          iVar18 = **(int **)(pcVar42 + 0x20);
        }
        else {
          if (cVar50 == -0x77) {
            pcVar42 = *(char **)(pcVar32 + 0x20);
            goto LAB_0109fb64;
          }
          iVar18 = 1;
        }
        pcVar42 = *(char **)(param_2 + 0x18);
        iVar56 = *(int *)((long)param_1 + 0x44) + -1;
        *(int *)((long)param_1 + 0x44) = iVar56;
        if ((int)param_1[6] != 0) break;
        cVar12 = *pcVar42;
        cVar50 = cVar12;
        if (cVar12 == -0x51) {
          cVar50 = pcVar42[2];
        }
        pcVar43 = pcVar42;
        if (cVar50 == -0x50) {
LAB_010a053c:
          iVar23 = **(int **)(pcVar43 + 0x20);
        }
        else {
          if (cVar50 == -0x77) {
            pcVar43 = *(char **)(pcVar42 + 0x20);
            goto LAB_010a053c;
          }
          iVar23 = 1;
        }
        if (iVar18 != iVar23) {
switchD_0109f928_caseD_b0:
          sqlite3ErrorMsg(param_1,"row value misused");
          break;
        }
        cVar50 = '8';
        if (cVar52 != '7') {
          cVar50 = cVar52;
        }
        uVar19 = *(uint *)(param_2 + 4);
        cVar10 = '6';
        if (cVar52 != '9') {
          cVar10 = cVar50;
        }
        cVar50 = '5';
        if (cVar52 != '4') {
          cVar50 = cVar10;
        }
        if (cVar49 == -0x77) {
          local_120 = sqlite3CodeSubselect(param_1,pcVar32);
          cVar12 = *pcVar42;
        }
        else {
          local_120 = 0;
        }
        if (cVar12 == -0x77) {
          local_128 = sqlite3CodeSubselect(param_1,pcVar42);
        }
        else {
          local_128 = 0;
        }
        sqlite3VdbeAddOp2(plVar51,0x46,1,uVar57);
        uVar29 = 0;
        iVar23 = 0;
        lVar39 = 8;
        goto LAB_010a0b58;
      }
    }
    else if (cVar50 == -0x77) {
      pcVar42 = *(char **)(pcVar32 + 0x20);
      goto LAB_0109fac0;
    }
    uVar17 = sqlite3ExprCodeTemp(param_1,pcVar32,(long)&local_74 + 4);
    uVar20 = sqlite3ExprCodeTemp(param_1,*(undefined8 *)(param_2 + 0x18),&local_74);
    iVar18 = (int)plVar51[0x13];
    if (iVar18 < *(int *)((long)plVar51 + 0x9c)) {
      puVar36 = (undefined8 *)(plVar51[0x12] + (long)iVar18 * 0x18);
      *(int *)(plVar51 + 0x13) = iVar18 + 1;
      *puVar36 = 0x100000046;
      *(uint *)(puVar36 + 1) = param_3;
      *(undefined4 *)((long)puVar36 + 0xc) = 0;
      puVar36[2] = 0;
    }
    else {
      growOp3(plVar51,0x46,1,uVar57,0);
    }
    codeCompare(param_1,pcVar32,*(undefined8 *)(param_2 + 0x18),cVar52,uVar17,uVar20,
                (int)plVar51[0x13] + 2,local_d0,*(uint *)(param_2 + 4) >> 9 & 1);
    iVar18 = (int)plVar51[0x13];
    if (bVar15) {
      if (iVar18 < *(int *)((long)plVar51 + 0x9c)) {
        puVar36 = (undefined8 *)(plVar51[0x12] + (long)iVar18 * 0x18);
        *(int *)(plVar51 + 0x13) = iVar18 + 1;
        *puVar36 = 0x46;
        *(uint *)(puVar36 + 1) = param_3;
        *(undefined4 *)((long)puVar36 + 0xc) = 0;
        puVar36[2] = 0;
      }
      else {
        cVar52 = 'F';
        uVar17 = 0;
LAB_010a04e0:
        growOp3(plVar51,cVar52,uVar17,uVar57,0);
      }
    }
    else if (iVar18 < *(int *)((long)plVar51 + 0x9c)) {
      puVar30 = (undefined4 *)(plVar51[0x12] + (long)iVar18 * 0x18);
      *(int *)(plVar51 + 0x13) = iVar18 + 1;
      *puVar30 = 0x5a;
      puVar30[1] = uVar17;
      puVar30[2] = param_3;
      puVar30[3] = uVar20;
      *(undefined8 *)(puVar30 + 4) = 0;
    }
    else {
      growOp3(plVar51,0x5a,uVar17,uVar57,uVar20);
    }
    break;
  case 'G':
    lVar39 = param_1[0x15];
    if ((lVar39 == 0) && (*(char *)((long)param_1 + 0x1e) == '\0')) {
      sqlite3ErrorMsg(param_1,"RAISE() may only be used within a trigger-program");
      return 0;
    }
    cVar52 = param_2[1];
    if (cVar52 == '\x04') {
      sqlite3VdbeAddOp4(plVar51,0x45,0,4,0,*(undefined8 *)(param_2 + 8),0);
    }
    else {
      if (cVar52 == '\x02') {
        plVar51 = param_1;
        if ((long *)param_1[0x14] != (long *)0x0) {
          plVar51 = (long *)param_1[0x14];
        }
        *(undefined1 *)((long)plVar51 + 0x21) = 1;
      }
      uVar17 = 0x713;
      if (lVar39 == 0) {
        uVar17 = 1;
      }
      sqlite3HaltConstraint(param_1,uVar17,cVar52,*(undefined8 *)(param_2 + 8),0,0);
    }
    break;
  case 'M':
    lVar39 = *(long *)(param_2 + 0x40);
    uVar35 = *(ushort *)(param_2 + 0x30);
    uVar29 = (ulong)(short)uVar35;
    uVar71 = uVar35;
    if (((long)uVar29 < 0) || ((*(uint *)(lVar39 + 0x30) >> 5 & 1) == 0)) goto LAB_010a1594;
    lVar26 = *(long *)(lVar39 + 8);
    if (uVar35 == 0) {
      uVar71 = 0;
      goto LAB_010a157c;
    }
    if (uVar35 < 5) {
      lVar58 = 0;
      uVar71 = 0;
      goto LAB_010a1558;
    }
    if (uVar35 < 0x11) {
      lVar58 = 0;
      uVar71 = 0;
      goto LAB_010a14f0;
    }
    uVar28 = 0;
    uVar63 = 0;
    uVar41 = 0x10;
    if ((uVar35 & 0xf) != 0) {
      uVar41 = uVar29 & 0xf;
    }
    puVar46 = (ushort *)(lVar26 + 0x8e);
    lVar58 = uVar29 - uVar41;
    uVar31 = uVar29;
    auVar74 = ZEXT816(0);
    do {
      uVar31 = uVar31 - 0x10;
      uVar71 = *puVar46;
      puVar3 = puVar46 + 8;
      puVar47 = puVar46 + 0x10;
      puVar4 = puVar46 + 0x18;
      puVar1 = puVar46 + 0x20;
      puVar5 = puVar46 + 0x28;
      puVar6 = puVar46 + 0x30;
      puVar7 = puVar46 + 0x38;
      sVar16 = (ushort)(~(byte)(puVar46[-0x40] >> 5) & 1) + (short)uVar28;
      sVar59 = (ushort)(~((byte)puVar46[-0x38] >> 5) & 1) + (short)((ulong)uVar28 >> 0x10);
      sVar60 = (ushort)(~((byte)puVar46[-0x30] >> 5) & 1) + (short)((ulong)uVar28 >> 0x20);
      sVar61 = (ushort)(~(byte)(puVar46[-0x28] >> 5) & 1) + (short)((ulong)uVar28 >> 0x30);
      uVar28 = CONCAT26(sVar61,CONCAT24(sVar60,CONCAT22(sVar59,sVar16)));
      sVar62 = (ushort)(~(byte)(puVar46[-0x20] >> 5) & 1) + (short)uVar63;
      sVar64 = (ushort)(~(byte)(puVar46[-0x18] >> 5) & 1) + (short)((ulong)uVar63 >> 0x10);
      sVar65 = (ushort)(~(byte)(puVar46[-0x10] >> 5) & 1) + (short)((ulong)uVar63 >> 0x20);
      sVar66 = (ushort)(~(byte)(puVar46[-8] >> 5) & 1) + (short)((ulong)uVar63 >> 0x30);
      uVar63 = CONCAT26(sVar66,CONCAT24(sVar65,CONCAT22(sVar64,sVar62)));
      puVar46 = puVar46 + 0x80;
      uVar72 = CONCAT16(~((byte)*puVar4 >> 5),
                        (uint6)(CONCAT14(~((byte)*puVar47 >> 5),
                                         (uint)(CONCAT12(~((byte)*puVar3 >> 5),
                                                         (ushort)(~(byte)(uVar71 >> 5) & 1)) &
                                               0x1ffff)) & 0x1ffffffff)) & 0x1ffffffffffff;
      auVar70._0_2_ = (short)uVar72 + auVar74._0_2_;
      auVar70._2_2_ = (short)(uVar72 >> 0x10) + auVar74._2_2_;
      auVar70._4_2_ = (short)(uVar72 >> 0x20) + auVar74._4_2_;
      auVar70._6_2_ = (ushort)(byte)(uVar72 >> 0x30) + auVar74._6_2_;
      auVar70._8_2_ = (ushort)(~(byte)(*puVar1 >> 5) & 1) + auVar74._8_2_;
      auVar70._10_2_ = (ushort)(~((byte)*puVar5 >> 5) & 1) + auVar74._10_2_;
      auVar70._12_2_ = (ushort)(~((byte)*puVar6 >> 5) & 1) + auVar74._12_2_;
      auVar70._14_2_ = (ushort)(~((byte)*puVar7 >> 5) & 1) + auVar74._14_2_;
      auVar74 = auVar70;
    } while (uVar41 != uVar31);
    uVar71 = auVar70._0_2_ + sVar16 + auVar70._2_2_ + sVar59 + auVar70._4_2_ + sVar60 +
             auVar70._6_2_ + sVar61 + auVar70._8_2_ + sVar62 + auVar70._10_2_ + sVar64 +
             auVar70._12_2_ + sVar65 + auVar70._14_2_ + sVar66;
    if (4 < uVar41) {
LAB_010a14f0:
      uVar31 = (ulong)uVar71;
      uVar41 = 4;
      if ((uVar35 & 3) != 0) {
        uVar41 = uVar29 & 3;
      }
      lVar34 = lVar58 * 0x10;
      lVar45 = uVar41 + lVar58;
      lVar58 = uVar29 - uVar41;
      lVar45 = lVar45 - uVar29;
      puVar46 = (ushort *)(lVar26 + lVar34 + 0x2e);
      do {
        puVar1 = puVar46 + -0x10;
        puVar47 = puVar46 + -8;
        lVar45 = lVar45 + 4;
        puVar3 = puVar46 + 8;
        uVar71 = *puVar46;
        puVar46 = puVar46 + 0x20;
        uVar67 = CONCAT14(~(byte)(uVar71 >> 5),
                          (uint)(CONCAT12(~(byte)(*puVar47 >> 5),(ushort)(~(byte)(*puVar1 >> 5) & 1)
                                         ) & 0x1ffff)) & 0x1ffffffff;
        sVar16 = (short)uVar67 + (short)uVar31;
        sVar59 = (short)(uVar67 >> 0x10) + (short)(uVar31 >> 0x10);
        sVar60 = (ushort)(byte)(uVar67 >> 0x20) + (short)(uVar31 >> 0x20);
        sVar61 = (ushort)(~(byte)(*puVar3 >> 5) & 1) + (short)(uVar31 >> 0x30);
        uVar31 = CONCAT26(sVar61,CONCAT24(sVar60,CONCAT22(sVar59,sVar16)));
      } while (lVar45 != 0);
      uVar71 = sVar16 + sVar59 + sVar60 + sVar61;
    }
LAB_010a1558:
    lVar34 = uVar29 - lVar58;
    puVar46 = (ushort *)(lVar26 + lVar58 * 0x10 + 0xe);
    do {
      lVar34 = lVar34 + -1;
      uVar71 = ((*puVar46 >> 5 ^ 0xffff) & 1) + uVar71;
      puVar46 = puVar46 + 8;
    } while (lVar34 != 0);
LAB_010a157c:
    if ((*(ushort *)(lVar26 + uVar29 * 0x10 + 0xe) >> 5 & 1) != 0) {
      uVar71 = (uVar35 - uVar71) + *(short *)(lVar39 + 0x38);
    }
LAB_010a1594:
    iVar56 = (int)plVar51[0x13];
    iVar18 = *(int *)(param_2 + 0x2c) + *(int *)(param_2 + 0x2c) * (int)*(short *)(lVar39 + 0x36) +
             1 + (int)(short)uVar71;
    if (iVar56 < *(int *)((long)plVar51 + 0x9c)) {
      puVar30 = (undefined4 *)(plVar51[0x12] + (long)iVar56 * 0x18);
      *(int *)(plVar51 + 0x13) = iVar56 + 1;
      *puVar30 = 0x9b;
      puVar30[1] = iVar18;
      puVar30[2] = param_3;
      puVar30[3] = 0;
      *(undefined8 *)(puVar30 + 4) = 0;
    }
    else {
      growOp3(plVar51,0x9b,iVar18,uVar57,0);
    }
    if ((-1 < (short)uVar35) && (*(char *)(*(long *)(lVar39 + 8) + uVar29 * 0x10 + 9) == 'E')) {
      sqlite3VdbeAddOp1(plVar51,0x55,uVar57);
    }
    break;
  case 'p':
  case -0x53:
  case -0x4c:
    goto switchD_0109f928_caseD_70;
  case 't':
    iVar18 = (int)plVar51[0x13];
    uVar28 = *(undefined8 *)(param_2 + 8);
    if (iVar18 < *(int *)((long)plVar51 + 0x9c)) {
      puVar36 = (undefined8 *)(plVar51[0x12] + (long)iVar18 * 0x18);
      *(int *)(plVar51 + 0x13) = iVar18 + 1;
      *puVar36 = 0x74;
      *(uint *)(puVar36 + 1) = param_3;
      *(undefined4 *)((long)puVar36 + 0xc) = 0;
      puVar36[2] = 0;
    }
    else {
      iVar18 = growOp3(plVar51,0x74,0,uVar57,0);
    }
    if (*(char *)(*plVar51 + 99) != '\0') {
      return uVar57;
    }
    if (iVar18 < 0) {
      iVar18 = (int)plVar51[0x13] + -1;
    }
    vdbeChangeP4Full(plVar51,plVar51[0x12] + (long)iVar18 * 0x18,uVar28,0);
    return uVar57;
  case -0x68:
    s = *(c_char **)(param_2 + 8);
    if (s == (c_char *)0x0) {
      return uVar57;
    }
    uVar25 = strlen(s);
    sqlite3AtoF(s,&local_c0,(uint)uVar25 & 0x3fffffff,1);
    puVar36 = (undefined8 *)sqlite3DbMallocRawNN(*plVar51,8);
    if (puVar36 != (undefined8 *)0x0) {
      *puVar36 = CONCAT44(uStack_bc,local_c0);
    }
    sqlite3VdbeAddOp4(plVar51,0x98,0,uVar57,0,puVar36,0xfffffff3);
    return uVar57;
  case -0x67:
    lVar39 = *(long *)(param_2 + 8);
    uVar25 = strlen((c_char *)(lVar39 + 2));
    uVar19 = (uint)uVar25 & 0x3fffffff;
    iVar18 = (int)(uVar19 - 1) / 2;
    uVar29 = sqlite3DbMallocRawNN(*plVar51,iVar18 + 1);
    if (uVar29 == 0) goto LAB_010a0a50;
    if (uVar19 < 3) {
      uVar41 = 0;
      goto LAB_010a0a4c;
    }
    uVar31 = (ulong)(uVar19 - 2);
    uVar41 = uVar31;
    if (uVar31 < 3) {
      uVar41 = 2;
    }
    if ((uVar19 - 2 < 0x3f) ||
       ((uVar29 < lVar39 + (uVar31 - 1 & 0xfffffffffffffffe) + 4 &&
        (lVar39 + 2U < uVar29 + (uVar31 - 1 >> 1) + 1)))) {
      uVar38 = 0;
      goto LAB_010a00b4;
    }
    uVar44 = 0;
    uVar2 = (uVar41 - 1 >> 1) + 1;
    uVar41 = uVar2 & 0x7fffffffffffffe0;
    uVar38 = uVar41 << 1;
    pbVar37 = (byte *)(lVar39 + 0x22);
    do {
      uVar48 = uVar44 & 0x7fffffffffffffe0;
      uVar44 = uVar44 + 0x20;
      puVar36 = (undefined8 *)(uVar29 + uVar48);
      auVar68[0] = (~-((pbVar37[-0x1f] & 0x40) == 0) & 9U) + pbVar37[-0x1f];
      auVar68[1] = (~-((pbVar37[-0x1d] & 0x40) == 0) & 9U) + pbVar37[-0x1d];
      auVar68[2] = (~-((pbVar37[-0x1b] & 0x40) == 0) & 9U) + pbVar37[-0x1b];
      auVar68[3] = (~-((pbVar37[-0x19] & 0x40) == 0) & 9U) + pbVar37[-0x19];
      auVar68[4] = (~-((pbVar37[-0x17] & 0x40) == 0) & 9U) + pbVar37[-0x17];
      auVar68[5] = (~-((pbVar37[-0x15] & 0x40) == 0) & 9U) + pbVar37[-0x15];
      auVar68[6] = (~-((pbVar37[-0x13] & 0x40) == 0) & 9U) + pbVar37[-0x13];
      auVar68[7] = (~-((pbVar37[-0x11] & 0x40) == 0) & 9U) + pbVar37[-0x11];
      auVar68[8] = (~-((pbVar37[-0xf] & 0x40) == 0) & 9U) + pbVar37[-0xf];
      auVar68[9] = (~-((pbVar37[-0xd] & 0x40) == 0) & 9U) + pbVar37[-0xd];
      auVar68[10] = (~-((pbVar37[-0xb] & 0x40) == 0) & 9U) + pbVar37[-0xb];
      auVar68[0xb] = (~-((pbVar37[-9] & 0x40) == 0) & 9U) + pbVar37[-9];
      auVar68[0xc] = (~-((pbVar37[-7] & 0x40) == 0) & 9U) + pbVar37[-7];
      auVar68[0xd] = (~-((pbVar37[-5] & 0x40) == 0) & 9U) + pbVar37[-5];
      auVar68[0xe] = (~-((pbVar37[-3] & 0x40) == 0) & 9U) + pbVar37[-3];
      auVar68[0xf] = (~-((pbVar37[-1] & 0x40) == 0) & 9U) + pbVar37[-1];
      auVar73[0] = (~-((pbVar37[1] & 0x40) == 0) & 9U) + pbVar37[1];
      auVar73[1] = (~-((pbVar37[3] & 0x40) == 0) & 9U) + pbVar37[3];
      auVar73[2] = (~-((pbVar37[5] & 0x40) == 0) & 9U) + pbVar37[5];
      auVar73[3] = (~-((pbVar37[7] & 0x40) == 0) & 9U) + pbVar37[7];
      auVar73[4] = (~-((pbVar37[9] & 0x40) == 0) & 9U) + pbVar37[9];
      auVar73[5] = (~-((pbVar37[0xb] & 0x40) == 0) & 9U) + pbVar37[0xb];
      auVar73[6] = (~-((pbVar37[0xd] & 0x40) == 0) & 9U) + pbVar37[0xd];
      auVar73[7] = (~-((pbVar37[0xf] & 0x40) == 0) & 9U) + pbVar37[0xf];
      auVar73[8] = (~-((pbVar37[0x11] & 0x40) == 0) & 9U) + pbVar37[0x11];
      auVar73[9] = (~-((pbVar37[0x13] & 0x40) == 0) & 9U) + pbVar37[0x13];
      auVar73[10] = (~-((pbVar37[0x15] & 0x40) == 0) & 9U) + pbVar37[0x15];
      auVar73[0xb] = (~-((pbVar37[0x17] & 0x40) == 0) & 9U) + pbVar37[0x17];
      auVar73[0xc] = (~-((pbVar37[0x19] & 0x40) == 0) & 9U) + pbVar37[0x19];
      auVar73[0xd] = (~-((pbVar37[0x1b] & 0x40) == 0) & 9U) + pbVar37[0x1b];
      auVar73[0xe] = (~-((pbVar37[0x1d] & 0x40) == 0) & 9U) + pbVar37[0x1d];
      auVar73[0xf] = (~-((pbVar37[0x1f] & 0x40) == 0) & 9U) + pbVar37[0x1f];
      auVar69[1] = (~-((pbVar37[-0x1e] & 0x40) == 0) & 9U) + pbVar37[-0x1e];
      auVar69[0] = (~-((pbVar37[-0x20] & 0x40) == 0) & 9U) + pbVar37[-0x20];
      auVar69[2] = (~-((pbVar37[-0x1c] & 0x40) == 0) & 9U) + pbVar37[-0x1c];
      auVar69[3] = (~-((pbVar37[-0x1a] & 0x40) == 0) & 9U) + pbVar37[-0x1a];
      auVar69[4] = (~-((pbVar37[-0x18] & 0x40) == 0) & 9U) + pbVar37[-0x18];
      auVar69[5] = (~-((pbVar37[-0x16] & 0x40) == 0) & 9U) + pbVar37[-0x16];
      auVar69[6] = (~-((pbVar37[-0x14] & 0x40) == 0) & 9U) + pbVar37[-0x14];
      auVar69[7] = (~-((pbVar37[-0x12] & 0x40) == 0) & 9U) + pbVar37[-0x12];
      auVar69[8] = (~-((pbVar37[-0x10] & 0x40) == 0) & 9U) + pbVar37[-0x10];
      auVar69[9] = (~-((pbVar37[-0xe] & 0x40) == 0) & 9U) + pbVar37[-0xe];
      auVar69[10] = (~-((pbVar37[-0xc] & 0x40) == 0) & 9U) + pbVar37[-0xc];
      auVar69[0xb] = (~-((pbVar37[-10] & 0x40) == 0) & 9U) + pbVar37[-10];
      auVar69[0xc] = (~-((pbVar37[-8] & 0x40) == 0) & 9U) + pbVar37[-8];
      auVar69[0xd] = (~-((pbVar37[-6] & 0x40) == 0) & 9U) + pbVar37[-6];
      auVar69[0xe] = (~-((pbVar37[-4] & 0x40) == 0) & 9U) + pbVar37[-4];
      auVar69[0xf] = (~-((pbVar37[-2] & 0x40) == 0) & 9U) + pbVar37[-2];
      auVar69 = NEON_sli(auVar68,auVar69,4,1);
      auVar74[1] = (~-((pbVar37[2] & 0x40) == 0) & 9U) + pbVar37[2];
      auVar74[0] = (~-((*pbVar37 & 0x40) == 0) & 9U) + *pbVar37;
      auVar74[2] = (~-((pbVar37[4] & 0x40) == 0) & 9U) + pbVar37[4];
      auVar74[3] = (~-((pbVar37[6] & 0x40) == 0) & 9U) + pbVar37[6];
      auVar74[4] = (~-((pbVar37[8] & 0x40) == 0) & 9U) + pbVar37[8];
      auVar74[5] = (~-((pbVar37[10] & 0x40) == 0) & 9U) + pbVar37[10];
      auVar74[6] = (~-((pbVar37[0xc] & 0x40) == 0) & 9U) + pbVar37[0xc];
      auVar74[7] = (~-((pbVar37[0xe] & 0x40) == 0) & 9U) + pbVar37[0xe];
      auVar74[8] = (~-((pbVar37[0x10] & 0x40) == 0) & 9U) + pbVar37[0x10];
      auVar74[9] = (~-((pbVar37[0x12] & 0x40) == 0) & 9U) + pbVar37[0x12];
      auVar74[10] = (~-((pbVar37[0x14] & 0x40) == 0) & 9U) + pbVar37[0x14];
      auVar74[0xb] = (~-((pbVar37[0x16] & 0x40) == 0) & 9U) + pbVar37[0x16];
      auVar74[0xc] = (~-((pbVar37[0x18] & 0x40) == 0) & 9U) + pbVar37[0x18];
      auVar74[0xd] = (~-((pbVar37[0x1a] & 0x40) == 0) & 9U) + pbVar37[0x1a];
      auVar74[0xe] = (~-((pbVar37[0x1c] & 0x40) == 0) & 9U) + pbVar37[0x1c];
      auVar74[0xf] = (~-((pbVar37[0x1e] & 0x40) == 0) & 9U) + pbVar37[0x1e];
      auVar74 = NEON_sli(auVar73,auVar74,4,1);
      puVar36[1] = auVar69._8_8_;
      *puVar36 = auVar69._0_8_;
      puVar36[3] = auVar74._8_8_;
      puVar36[2] = auVar74._0_8_;
      pbVar37 = pbVar37 + 0x40;
    } while (uVar41 != uVar44);
    if (uVar2 != uVar41) {
LAB_010a00b4:
      uVar41 = (uVar38 + 2 >> 1) - 1;
      pbVar37 = (byte *)(uVar29 + (uVar38 >> 1));
      do {
        lVar26 = lVar39 + uVar38;
        uVar38 = uVar38 + 2;
        uVar41 = uVar41 + 1;
        cVar52 = *(char *)(lVar26 + 2);
        cVar49 = *(char *)(lVar26 + 3);
        *pbVar37 = ((byte)((uint)(int)(char)(cVar49 << 1) >> 7) & 0xf9) + cVar49 & 0xf |
                   (((byte)((uint)(int)(char)(cVar52 << 1) >> 7) & 0xf9) + cVar52) * '\x10';
        pbVar37 = pbVar37 + 1;
      } while (uVar38 < uVar31);
    }
LAB_010a0a4c:
    *(undefined1 *)(uVar29 + uVar41) = 0;
LAB_010a0a50:
    sqlite3VdbeAddOp4(plVar51,0x4b,iVar18,uVar57,0,uVar29,0xfffffff9);
    return uVar57;
  case -0x66:
    uVar28 = 0;
    goto LAB_010a0220;
  case -0x65:
    iVar18 = (int)plVar51[0x13];
    sVar16 = *(short *)(param_2 + 0x30);
    if (iVar18 < *(int *)((long)plVar51 + 0x9c)) {
      puVar30 = (undefined4 *)(plVar51[0x12] + (long)iVar18 * 0x18);
      *(int *)(plVar51 + 0x13) = iVar18 + 1;
      *puVar30 = 0x4c;
      puVar30[1] = (int)sVar16;
      puVar30[2] = param_3;
      puVar30[3] = 0;
      *(undefined8 *)(puVar30 + 4) = 0;
    }
    else {
      growOp3(plVar51,0x4c,(long)sVar16,uVar57,0);
    }
    if (*(char *)(*(long *)(param_2 + 8) + 1) == '\0') {
      return uVar57;
    }
    puVar30 = (undefined4 *)param_1[0x24];
    if (puVar30 == (undefined4 *)0x0) goto LAB_010a07d8;
    iVar18 = 2;
    goto LAB_010a07b8;
  case -100:
    puVar55 = *(uint **)(param_2 + 0x20);
    lVar26 = *param_1;
    iVar18 = *(int *)((long)param_1 + 0x44) + -1;
    uVar19 = *puVar55;
    *(int *)((long)param_1 + 0x44) = iVar18;
    lVar39 = *(long *)(param_2 + 0x10);
    if (lVar39 == 0) {
      piVar33 = (int *)0x0;
      local_e0 = (code *)0x0;
    }
    else {
      local_e0 = (code *)exprDup(lVar26,lVar39,0,0);
      if (*(char *)(lVar26 + 99) != '\0') {
        if (local_e0 != (code *)0x0) {
          sqlite3ExprDeleteNN(lVar26,local_e0);
        }
        break;
      }
      uVar17 = exprCodeVector(param_1,local_e0,(long)&local_74 + 4);
      exprToRegister(local_e0,uVar17);
      piVar33 = &local_c0;
      local_80 = 0;
      local_74 = local_74 & 0xffffffff;
      uStack_b8 = 0;
      uStack_b4 = 0;
      uStack_bc = 0;
      local_a8 = (int *)0x0;
      uStack_98 = 0;
      local_a0 = 0;
      uStack_88 = 0;
      uStack_90 = 0;
      local_c0 = 0x35;
      local_b0 = local_e0;
    }
    if (1 < (int)uVar19) {
      iVar56 = 0;
      puVar53 = puVar55 + 8;
      do {
        if (lVar39 == 0) {
          piVar33 = *(int **)(puVar53 + -6);
        }
        else {
          local_a8 = *(int **)(puVar53 + -6);
        }
        iVar23 = *(int *)((long)param_1 + 0x44);
        *(int *)((long)param_1 + 0x44) = iVar23 + -1;
        sqlite3ExprIfFalse(param_1,piVar33,iVar23 + -1,0x10);
        lVar58 = *(long *)puVar53;
        if ((param_1[2] != 0) &&
           (uVar24 = sqlite3ExprCodeTarget(param_1,lVar58,uVar57), uVar24 != param_3)) {
          if ((lVar58 == 0) || ((*(byte *)(lVar58 + 6) >> 5 & 1) == 0)) {
            uVar27 = 0x4f;
          }
          else {
            uVar27 = 0x4e;
          }
          lVar58 = param_1[2];
          iVar22 = *(int *)(lVar58 + 0x98);
          if (iVar22 < *(int *)(lVar58 + 0x9c)) {
            puVar40 = (undefined1 *)(*(long *)(lVar58 + 0x90) + (long)iVar22 * 0x18);
            *(int *)(lVar58 + 0x98) = iVar22 + 1;
            *puVar40 = uVar27;
            *(undefined2 *)(puVar40 + 2) = 0;
            *(uint *)(puVar40 + 4) = uVar24;
            *(uint *)(puVar40 + 8) = param_3;
            *(undefined4 *)(puVar40 + 0xc) = 0;
            *(undefined8 *)(puVar40 + 0x10) = 0;
            puVar40[1] = 0;
          }
          else {
            growOp3();
          }
        }
        iVar22 = (int)plVar51[0x13];
        if (iVar22 < *(int *)((long)plVar51 + 0x9c)) {
          puVar36 = (undefined8 *)(plVar51[0x12] + (long)iVar22 * 0x18);
          *(int *)(plVar51 + 0x13) = iVar22 + 1;
          *puVar36 = 0xb;
          puVar36[2] = 0;
          *(int *)(puVar36 + 1) = iVar18;
          *(undefined4 *)((long)puVar36 + 0xc) = 0;
        }
        else {
          growOp3(plVar51,0xb,0,iVar18,0);
        }
        lVar58 = plVar51[3];
        if (*(int *)(lVar58 + 0x44) + *(int *)(lVar58 + 0x48) < 0) {
          resizeResolveLabel(lVar58,plVar51);
        }
        else {
          *(int *)(*(long *)(lVar58 + 0x50) + (long)-iVar23 * 4) = (int)plVar51[0x13];
        }
        iVar56 = iVar56 + 2;
        puVar53 = puVar53 + 0xc;
      } while (iVar56 < (int)(uVar19 - 1));
    }
    if ((uVar19 & 1) == 0) {
      sqlite3VdbeAddOp2(plVar51,0x49,0,uVar57);
    }
    else {
      sqlite3ExprCode(param_1,*(undefined8 *)(puVar55 + (long)(int)(uVar19 - 1) * 6 + 2),uVar57);
    }
    if (local_e0 != (code *)0x0) {
      sqlite3ExprDeleteNN(lVar26);
    }
    iVar56 = (int)plVar51[0x13];
    if (*(char *)(*plVar51 + 99) == '\0') {
      pcVar32 = (char *)(plVar51[0x12] + (long)iVar56 * 0x18 + -0x18);
    }
    else {
      pcVar32 = &sqlite3VdbeGetOp_dummy;
    }
    if ((*pcVar32 == 'N') && (0 < iVar56)) {
      *(undefined2 *)(plVar51[0x12] + (long)iVar56 * 0x18 + -0x16) = 1;
    }
    sqlite3VdbeResolveLabel(plVar51,iVar18);
    break;
  case -0x5a:
switchD_0109f928_caseD_a6:
    if (((byte)param_2[4] >> 3 & 1) != 0) {
      uVar57 = sqlite3ExprCodeTarget(param_1,*(undefined8 *)(param_2 + 0x10),uVar57);
      lVar39 = *(long *)(param_2 + 0x40);
      uVar57 = uVar57 & 0xffffffff;
      if (lVar39 == 0) {
        pbVar37 = (byte *)(param_2 + 1);
      }
      else {
        sVar16 = *(short *)(param_2 + 0x30);
        if (((long)sVar16 < 0) || (*(short *)(lVar39 + 0x36) <= sVar16)) {
          uVar19 = 0x44;
          goto LAB_010a1188;
        }
        pbVar37 = (byte *)(*(long *)(lVar39 + 8) + (long)sVar16 * 0x10 + 9);
      }
      uVar19 = (uint)*pbVar37;
      if (*pbVar37 < 0x42) {
        return uVar57;
      }
LAB_010a1188:
      sqlite3VdbeAddOp4(plVar51,0x5e,uVar57,1,0,
                        (long)&sqlite3ExprCodeTarget_zAff + (ulong)(uVar19 * 2 - 0x84),0xffffffff);
      return uVar57;
    }
    iVar18 = *(int *)(param_2 + 0x2c);
    if (iVar18 < 0) {
      uVar19 = *(uint *)(param_1 + 8);
      if ((int)uVar19 < 0) {
        uVar29 = (ulong)*(short *)(param_2 + 0x30);
        if ((long)uVar29 < 0) {
          return (ulong)~uVar19;
        }
        lVar39 = *(long *)(param_2 + 0x40);
        puVar36 = (undefined8 *)(*(long *)(lVar39 + 8) + uVar29 * 0x10);
        sVar16 = sqlite3TableColumnToStorage(lVar39,uVar29 & 0xffffffff);
        uVar71 = *(ushort *)((long)puVar36 + 0xe);
        uVar19 = (int)sVar16 - uVar19;
        if ((uVar71 & 0x60) != 0) {
          if ((uVar71 >> 8 & 1) != 0) {
            sqlite3ErrorMsg(param_1,"generated column loop on \"%s\"",*puVar36);
            return 0;
          }
          uVar35 = uVar71 | 0x100;
          *(ushort *)((long)puVar36 + 0xe) = uVar35;
          if ((uVar71 >> 7 & 1) != 0) {
            sqlite3ExprCodeGeneratedColumn(param_1,lVar39,puVar36,uVar19);
            uVar35 = *(ushort *)((long)puVar36 + 0xe);
          }
          *(ushort *)((long)puVar36 + 0xe) = uVar35 & 0xfe7f;
          return (ulong)uVar19;
        }
        if (*(char *)((long)puVar36 + 9) != 'E') {
          return (ulong)uVar19;
        }
        sqlite3VdbeAddOp2(plVar51,0x4f,uVar19,uVar57);
        goto LAB_010a0204;
      }
      iVar18 = uVar19 - 1;
    }
    sqlite3ExprCodeGetColumn
              (param_1,*(undefined8 *)(param_2 + 0x40),(long)*(short *)(param_2 + 0x30),iVar18,
               uVar57,param_2[2]);
    if (*(long *)(param_2 + 0x40) != 0) {
      return uVar57;
    }
    cVar52 = param_2[1];
    goto LAB_010a01fc;
  case -0x59:
    lVar39 = *(long *)(param_2 + 0x38);
    if (lVar39 != 0) {
      sVar16 = *(short *)(param_2 + 0x32);
      if ((-1 < sVar16) &&
         (*(int *)(lVar39 + 0x38) != (int)sVar16 && (int)sVar16 <= *(int *)(lVar39 + 0x38))) {
        return (ulong)*(uint *)(*(long *)(lVar39 + 0x30) + (long)(int)sVar16 * 0x20 + 0x10);
      }
    }
    sqlite3ErrorMsg(param_1,"misuse of aggregate: %s()",*(undefined8 *)(param_2 + 8));
    break;
  case -0x58:
    pcVar32 = *(char **)(param_2 + 0x38);
    plVar8 = (long *)(*(long *)(pcVar32 + 0x20) + (long)*(short *)(param_2 + 0x32) * 0x20);
    if (*pcVar32 == '\0') {
      return (ulong)*(uint *)((long)plVar8 + 0x14);
    }
    if (pcVar32[1] == '\0') goto switchD_0109f928_caseD_a6;
    lVar39 = *plVar8;
    sqlite3VdbeAddOp3(plVar51,0x5c,*(undefined4 *)(pcVar32 + 8),
                      (long)*(short *)((long)plVar8 + 0x1a),uVar57);
    if ((long)(short)plVar8[3] < 0) {
      return uVar57;
    }
    cVar52 = *(char *)(*(long *)(lVar39 + 8) + (long)(short)plVar8[3] * 0x10 + 9);
LAB_010a01fc:
    if (cVar52 != 'E') {
      return uVar57;
    }
LAB_010a0204:
    sqlite3VdbeAddOp1(plVar51,0x55,uVar57);
    return uVar57;
  case -0x57:
    goto switchD_0109f928_caseD_a9;
  case -0x55:
    if ((param_2[7] & 1U) != 0) {
      return (ulong)*(uint *)(*(long *)(param_2 + 0x40) + 0x60);
    }
    lVar39 = *param_1;
    uVar27 = *(undefined1 *)(lVar39 + 0x60);
    if (*(char *)((long)param_1 + 0x23) != '\0') {
      local_a0._0_6_ = CONCAT24(2,(undefined4)local_a0);
      uStack_b8 = 0x10a5fa8;
      uStack_b4 = 0;
      local_b0 = sqlite3SelectWalkFail;
      uStack_98 = uStack_98 & 0xffffffff00000000;
      walkExpr(&local_c0);
      if (local_a0._4_2_ != 0) {
        uVar57 = sqlite3ExprCodeRunJustOnce(param_1,param_2,0xffffffff);
        return uVar57;
      }
    }
    puVar55 = *(uint **)(param_2 + 0x20);
    if (puVar55 == (uint *)0x0) {
      uVar19 = 0;
    }
    else {
      uVar19 = *puVar55;
    }
    uVar28 = *(undefined8 *)(param_2 + 8);
    lVar26 = sqlite3FindFunction(lVar39,uVar28,uVar19,uVar27,0);
    if ((lVar26 == 0) || (*(long *)(lVar26 + 0x20) != 0)) {
      sqlite3ErrorMsg(param_1,"unknown function: %s()",uVar28);
      break;
    }
    if ((*(uint *)(lVar26 + 4) >> 0x16 & 1) != 0) {
      uVar57 = exprCodeInlineFunction(param_1,puVar55,*(undefined4 *)(lVar26 + 8),uVar57);
      return uVar57;
    }
    if ((*(uint *)(lVar26 + 4) & 0x280000) != 0) {
      sqlite3ExprFunctionUsable(param_1,param_2,lVar26);
    }
    if ((int)uVar19 < 1) {
      if (puVar55 == (uint *)0x0) {
        iVar18 = 0;
        uVar24 = 0;
        if ((*(byte *)(lVar26 + 4) >> 5 & 1) == 0) goto LAB_010a18c4;
        goto LAB_010a18a0;
      }
      lVar58 = 0;
      goto LAB_010a17e4;
    }
    uVar57 = 0;
    uVar24 = 0;
    lVar58 = 0;
    puVar53 = puVar55 + 2;
    do {
      if ((uVar57 < 0x20) && (iVar18 = sqlite3ExprIsConstant(*(undefined8 *)puVar53), iVar18 != 0))
      {
        uVar24 = 1 << (ulong)((uint)uVar57 & 0x1f) | uVar24;
      }
      if (((*(byte *)(lVar26 + 4) >> 5 & 1) != 0) && (lVar58 == 0)) {
        lVar58 = sqlite3ExprCollSeq(param_1,*(undefined8 *)puVar53);
      }
      uVar57 = uVar57 + 1;
      puVar53 = puVar53 + 6;
    } while (uVar19 != uVar57);
    if (puVar55 == (uint *)0x0) {
      iVar18 = 0;
    }
    else {
      if (uVar24 == 0) {
LAB_010a17e4:
        iVar18 = sqlite3GetTempRange(param_1,uVar19);
        uVar24 = 0;
      }
      else {
        iVar18 = (int)param_1[7] + 1;
        *(uint *)(param_1 + 7) = (int)param_1[7] + uVar19;
      }
      uVar9 = *(uint *)(lVar26 + 4) & 0xc0;
      if (uVar9 != 0) {
        cVar52 = **(char **)(puVar55 + 2);
        if ((cVar52 == -0x58) || (cVar52 == -0x5a)) {
          (*(char **)(puVar55 + 2))[2] = (char)uVar9;
        }
      }
      sqlite3ExprCodeExprList(param_1,puVar55,iVar18,0,3);
    }
    if ((int)uVar19 < 2) {
      if (uVar19 == 1) {
        lVar34 = 8;
        goto LAB_010a1868;
      }
    }
    else {
      lVar34 = 8;
      if ((param_2[4] & 0x80U) != 0) {
        lVar34 = 0x20;
      }
LAB_010a1868:
      lVar26 = sqlite3VtabOverloadFunction
                         (lVar39,lVar26,uVar19,*(undefined8 *)((long)puVar55 + lVar34));
    }
    if ((*(byte *)(lVar26 + 4) >> 5 & 1) != 0) {
      if (lVar58 == 0) {
LAB_010a18a0:
        lVar58 = *(long *)(lVar39 + 0x10);
      }
      sqlite3VdbeAddOp4(plVar51,0x53,0,0,0,lVar58,0xfffffffe);
    }
LAB_010a18c4:
    uVar57 = (ulong)param_3;
    sqlite3VdbeAddFunctionCall(param_1,uVar24,iVar18,uVar57,uVar19,lVar26,param_2[2]);
    if (uVar19 == 0) {
      return uVar57;
    }
    if (uVar24 != 0) {
      return uVar57;
    }
    if (uVar19 != 1) {
      if ((int)param_1[5] < (int)uVar19) {
        *(uint *)(param_1 + 5) = uVar19;
        *(int *)((long)param_1 + 0x2c) = iVar18;
        return uVar57;
      }
      return uVar57;
    }
    if (iVar18 == 0) {
      return uVar57;
    }
    bVar13 = *(byte *)((long)param_1 + 0x1f);
    if (bVar13 < 8) {
      *(byte *)((long)param_1 + 0x1f) = bVar13 + 1;
      *(int *)((long)param_1 + (ulong)bVar13 * 4 + 200) = iVar18;
      return uVar57;
    }
    return uVar57;
  case -0x54:
    pcVar32 = *(char **)(param_2 + 0x10);
    if (*pcVar32 == -0x68) {
      codeReal(plVar51,*(undefined8 *)(pcVar32 + 8),1,uVar57);
      return uVar57;
    }
    if (*pcVar32 == -0x66) {
      uVar28 = 1;
      param_2 = pcVar32;
LAB_010a0220:
      codeInteger(param_1,param_2,uVar28,uVar57);
      return uVar57;
    }
    local_c0 = CONCAT31(local_c0._1_3_,0x9a);
    uStack_bc = 0x4400;
    uStack_b8 = 0;
    uVar17 = sqlite3ExprCodeTemp(param_1,&local_c0,(long)&local_74 + 4);
    uVar20 = sqlite3ExprCodeTemp(param_1,*(undefined8 *)(param_2 + 0x10),&local_74);
    sqlite3VdbeAddOp3(plVar51,0x6b,uVar20,uVar17,uVar57);
    break;
  case -0x52:
    uVar17 = sqlite3ExprCodeTemp(param_1,*(undefined8 *)(param_2 + 0x10),(long)&local_74 + 4);
    lVar39 = *(long *)(param_2 + 0x18);
    bVar13 = *(byte *)(lVar39 + 5);
    while ((bVar13 >> 4 & 1) != 0) {
      lVar39 = *(long *)(lVar39 + 0x10);
      bVar13 = *(byte *)(lVar39 + 5);
    }
    cVar52 = param_2[2];
    bVar15 = *(char *)(*(long *)(lVar39 + 8) + 4) == '\0';
    iVar18 = (int)plVar51[0x13];
    if (iVar18 < *(int *)((long)plVar51 + 0x9c)) {
      puVar30 = (undefined4 *)(plVar51[0x12] + (long)iVar18 * 0x18);
      *(int *)(plVar51 + 0x13) = iVar18 + 1;
      *puVar30 = 0x59;
      puVar30[1] = uVar17;
      puVar30[2] = param_3;
      puVar30[3] = (uint)!bVar15;
      *(undefined8 *)(puVar30 + 4) = 0;
    }
    else {
      iVar18 = growOp3(plVar51,0x59,uVar17,uVar57);
    }
    if (*(char *)(*plVar51 + 99) == '\0') {
      lVar39 = plVar51[0x12] + (long)iVar18 * 0x18;
      *(undefined1 *)(lVar39 + 1) = 0xfd;
      *(uint *)(lVar39 + 0x10) = (uint)(bVar15 != (cVar52 == '-'));
    }
    break;
  case -0x51:
    return (ulong)*(uint *)(param_2 + 0x2c);
  case -0x50:
    goto switchD_0109f928_caseD_b0;
  case -0x4f:
    pcVar32 = *(char **)(param_2 + 0x10);
    if (*(int *)(pcVar32 + 0x2c) == 0) {
      uVar17 = sqlite3CodeSubselect(param_1,pcVar32);
      pcVar32 = *(char **)(param_2 + 0x10);
      *(undefined4 *)(pcVar32 + 0x2c) = uVar17;
    }
    cVar52 = *pcVar32;
    if (cVar52 == -0x51) {
      cVar52 = pcVar32[2];
    }
    pcVar42 = pcVar32;
    if (cVar52 != -0x50) {
      if (cVar52 != -0x77) {
        iVar18 = 1;
        goto LAB_010a0a0c;
      }
      pcVar42 = *(char **)(pcVar32 + 0x20);
    }
    iVar18 = **(int **)(pcVar42 + 0x20);
LAB_010a0a0c:
    if (*(int *)(param_2 + 0x2c) != iVar18) {
      sqlite3ErrorMsg(param_1,"%d columns assigned %d values");
      pcVar32 = *(char **)(param_2 + 0x10);
    }
    return (ulong)(uint)(*(int *)(pcVar32 + 0x2c) + (int)*(short *)(param_2 + 0x30));
  case -0x4e:
    iVar18 = (int)plVar51[0x13];
    uVar27 = *(undefined1 *)((long)param_1 + 0x23);
    uVar17 = *(undefined4 *)(param_2 + 0x2c);
    if (iVar18 < *(int *)((long)plVar51 + 0x9c)) {
      puVar30 = (undefined4 *)(plVar51[0x12] + (long)iVar18 * 0x18);
      *(int *)(plVar51 + 0x13) = iVar18 + 1;
      *puVar30 = 0x16;
      puVar30[1] = uVar17;
      *(undefined8 *)(puVar30 + 2) = 0;
      *(undefined8 *)(puVar30 + 4) = 0;
    }
    else {
      iVar18 = growOp3(plVar51,0x16,uVar17,0,0);
    }
    *(undefined1 *)((long)param_1 + 0x23) = 0;
    uVar19 = sqlite3ExprCodeTarget(param_1,*(undefined8 *)(param_2 + 0x10),uVar57);
    *(undefined1 *)((long)param_1 + 0x23) = uVar27;
    uVar57 = (ulong)uVar19;
    if (*(char *)(*plVar51 + 99) == '\0') {
      iVar56 = (int)plVar51[0x13] + -1;
      if (-1 < iVar18) {
        iVar56 = iVar18;
      }
      puVar40 = (undefined1 *)(plVar51[0x12] + (long)iVar56 * 0x18);
    }
    else {
      puVar40 = &sqlite3VdbeGetOp_dummy;
    }
    *(int *)(puVar40 + 8) = (int)plVar51[0x13];
    *(uint *)(puVar40 + 0xc) = uVar19;
  }
LAB_010a160c:
  if (local_74._4_4_ != 0) {
    bVar13 = *(byte *)((long)param_1 + 0x1f);
    if (bVar13 < 8) {
      *(byte *)((long)param_1 + 0x1f) = bVar13 + 1;
      *(int *)((long)param_1 + (ulong)bVar13 * 4 + 200) = local_74._4_4_;
    }
  }
  if ((int)local_74 != 0) {
    bVar13 = *(byte *)((long)param_1 + 0x1f);
    if (bVar13 < 8) {
      *(byte *)((long)param_1 + 0x1f) = bVar13 + 1;
      *(int *)((long)param_1 + (ulong)bVar13 * 4 + 200) = (int)local_74;
    }
  }
  return uVar57;
switchD_0109f928_caseD_70:
  param_2 = *(char **)(param_2 + 0x10);
  goto joined_r0x0109f8fc;
LAB_010a0b58:
  local_c0 = 0;
  local_6c[0] = 0;
  if (iVar23 != 0) {
    puVar40 = &sqlite3VdbeGetOp_dummy;
    if (*(char *)(*plVar51 + 99) == '\0') {
      iVar22 = (int)plVar51[0x13] + -1;
      if (-1 < iVar23) {
        iVar22 = iVar23;
      }
      puVar40 = (undefined1 *)(plVar51[0x12] + (long)iVar22 * 0x18);
    }
    *(int *)(puVar40 + 8) = (int)plVar51[0x13];
  }
  cVar49 = *pcVar32;
  iVar22 = (int)uVar29;
  if (cVar49 == -0x77) {
    pcVar43 = *(char **)(*(long *)(*(long *)(pcVar32 + 0x20) + 0x20) + lVar39);
    iVar21 = iVar22 + local_120;
  }
  else if (cVar49 == -0x50) {
    pcVar43 = *(char **)(*(long *)(pcVar32 + 0x20) + lVar39);
    iVar21 = sqlite3ExprCodeTemp(param_1,pcVar43,&local_c0);
  }
  else if (cVar49 == -0x51) {
    pcVar43 = pcVar32;
    if (pcVar32[2] == -0x50) {
      piVar33 = *(int **)(pcVar32 + 0x20);
LAB_010a0c28:
      if (1 < *piVar33) {
        pcVar43 = *(char **)((long)piVar33 + lVar39);
      }
    }
    else if (pcVar32[2] == -0x77) {
      piVar33 = *(int **)(*(long *)(pcVar32 + 0x20) + 0x20);
      goto LAB_010a0c28;
    }
    iVar21 = iVar22 + *(int *)(pcVar32 + 0x2c);
  }
  else {
    pcVar43 = (char *)0x0;
    iVar21 = 0;
  }
  cVar49 = *pcVar42;
  if (cVar49 == -0x77) {
    pcVar54 = *(char **)(*(long *)(*(long *)(pcVar42 + 0x20) + 0x20) + lVar39);
    iVar22 = iVar22 + local_128;
  }
  else if (cVar49 == -0x50) {
    pcVar54 = *(char **)(*(long *)(pcVar42 + 0x20) + lVar39);
    iVar22 = sqlite3ExprCodeTemp(param_1,pcVar54,local_6c);
  }
  else if (cVar49 == -0x51) {
    pcVar54 = pcVar42;
    if (pcVar42[2] == -0x50) {
      piVar33 = *(int **)(pcVar42 + 0x20);
LAB_010a0cd0:
      if (1 < *piVar33) {
        pcVar54 = *(char **)((long)piVar33 + lVar39);
      }
    }
    else if (pcVar42[2] == -0x77) {
      piVar33 = *(int **)(*(long *)(pcVar42 + 0x20) + 0x20);
      goto LAB_010a0cd0;
    }
    iVar22 = iVar22 + *(int *)(pcVar42 + 0x2c);
  }
  else {
    pcVar54 = (char *)0x0;
    iVar22 = 0;
  }
  iVar23 = (int)plVar51[0x13];
  codeCompare(param_1,pcVar43,pcVar54,cVar50,iVar21,iVar22,iVar56,local_d0,uVar19 >> 9 & 1);
  if ((local_c0 != 0) && (bVar13 = *(byte *)((long)param_1 + 0x1f), bVar13 < 8)) {
    *(byte *)((long)param_1 + 0x1f) = bVar13 + 1;
    *(int *)((long)param_1 + (ulong)bVar13 * 4 + 200) = local_c0;
  }
  if ((local_6c[0] != 0) && (bVar13 = *(byte *)((long)param_1 + 0x1f), bVar13 < 8)) {
    *(byte *)((long)param_1 + 0x1f) = bVar13 + 1;
    *(int *)((long)param_1 + (ulong)bVar13 * 4 + 200) = local_6c[0];
  }
  if (((cVar50 == '8') || (cVar50 == '6')) && ((long)uVar29 < (long)(int)(iVar18 - 1U))) {
    iVar23 = (int)plVar51[0x13];
    if (iVar23 < *(int *)((long)plVar51 + 0x9c)) {
      puVar40 = (undefined1 *)(plVar51[0x12] + (long)iVar23 * 0x18);
      *(int *)(plVar51 + 0x13) = iVar23 + 1;
      *puVar40 = 0x3a;
      *(undefined8 *)(puVar40 + 9) = 0;
      *(undefined8 *)(puVar40 + 1) = 0;
      *(undefined8 *)(puVar40 + 0x10) = 0;
    }
    else {
      iVar23 = growOp3(plVar51,0x3a,0,0,0);
    }
  }
  iVar11 = (int)plVar51[0x13];
  if (bVar14) {
    if (*(int *)((long)plVar51 + 0x9c) <= iVar11) {
      uVar28 = 0x5a;
      goto LAB_010a0e80;
    }
    puVar36 = (undefined8 *)(plVar51[0x12] + (long)iVar11 * 0x18);
    *(int *)(plVar51 + 0x13) = iVar11 + 1;
    *(undefined4 *)puVar36 = 0x5a;
    *(int *)((long)puVar36 + 4) = iVar21;
    *(uint *)(puVar36 + 1) = param_3;
    *(int *)((long)puVar36 + 0xc) = iVar22;
LAB_010a0e4c:
    puVar36[2] = 0;
  }
  else {
    if (iVar11 < *(int *)((long)plVar51 + 0x9c)) {
      puVar36 = (undefined8 *)(plVar51[0x12] + (long)iVar11 * 0x18);
      *(int *)(plVar51 + 0x13) = iVar11 + 1;
      *puVar36 = 0x46;
      *(uint *)(puVar36 + 1) = param_3;
      *(undefined4 *)((long)puVar36 + 0xc) = 0;
      goto LAB_010a0e4c;
    }
    uVar28 = 0x46;
    iVar21 = 0;
    iVar22 = 0;
LAB_010a0e80:
    growOp3(plVar51,uVar28,iVar21,param_3,iVar22);
  }
  uVar57 = (ulong)param_3;
  if (iVar18 - 1U == uVar29) goto LAB_010a0f2c;
  iVar22 = (int)plVar51[0x13];
  if (cVar50 == '5') {
    if (iVar22 < *(int *)((long)plVar51 + 0x9c)) {
      puVar30 = (undefined4 *)(plVar51[0x12] + (long)iVar22 * 0x18);
      *(int *)(plVar51 + 0x13) = iVar22 + 1;
      *puVar30 = 0x33;
      puVar30[1] = param_3;
      puVar30[2] = iVar56;
      puVar30[3] = 0;
      *(undefined8 *)(puVar30 + 4) = 0;
      cVar49 = '5';
    }
    else {
      growOp3(plVar51,0x33,uVar57,iVar56,0);
      cVar49 = '5';
    }
  }
  else {
    if (iVar22 < *(int *)((long)plVar51 + 0x9c)) {
      puVar36 = (undefined8 *)(plVar51[0x12] + (long)iVar22 * 0x18);
      *(int *)(plVar51 + 0x13) = iVar22 + 1;
      *puVar36 = 0xb;
      *(int *)(puVar36 + 1) = iVar56;
      *(undefined4 *)((long)puVar36 + 0xc) = 0;
      puVar36[2] = 0;
    }
    else {
      growOp3(plVar51,0xb,0,iVar56,0);
    }
    cVar49 = cVar52;
    if (iVar18 - 2 != uVar29) {
      cVar49 = cVar50;
    }
  }
  uVar29 = uVar29 + 1;
  lVar39 = lVar39 + 0x18;
  cVar50 = cVar49;
  goto LAB_010a0b58;
LAB_010a0f2c:
  if (*(char *)(*plVar51 + 99) == '\0') {
    iVar18 = (int)plVar51[0x13] + -1;
    if (-1 < iVar23) {
      iVar18 = iVar23;
    }
    puVar40 = (undefined1 *)(plVar51[0x12] + (long)iVar18 * 0x18);
  }
  else {
    puVar40 = &sqlite3VdbeGetOp_dummy;
  }
  *(int *)(puVar40 + 8) = (int)plVar51[0x13];
  sqlite3VdbeResolveLabel(plVar51,iVar56);
  if (cVar52 == '4') {
    sqlite3VdbeAddOp2(plVar51,0x13,uVar57,uVar57);
  }
  goto LAB_010a160c;
LAB_0109ffc4:
  do {
    pbVar37 = pbVar37 + 1;
    uVar29 = 0x42;
    uVar24 = uVar19 << 8;
    uVar19 = (byte)sqlite3UpperToLower[bVar13] | uVar24;
    iVar18 = (int)uVar41;
    if ((int)uVar19 < 0x636c6f62) {
      if (uVar19 == 0x626c6f62) {
        uVar29 = 0x41;
        if ((iVar18 != 0x43) && (iVar18 != 0x45)) goto LAB_010a0014;
      }
      else if (uVar19 != 0x63686172) {
LAB_010a0014:
        if (((uVar19 == 0x666c6f61 || uVar19 == 0x7265616c) || uVar19 == 0x646f7562) &&
           (iVar18 == 0x43)) {
          uVar29 = 0x45;
        }
        else {
          uVar29 = uVar41;
          if (((uint)(byte)sqlite3UpperToLower[bVar13] | uVar24 & 0xffffff) == 0x696e74) {
            uVar41 = 0x44;
            break;
          }
        }
      }
    }
    else if ((uVar19 != 0x636c6f62) && (uVar19 != 0x74657874)) goto LAB_010a0014;
    uVar41 = uVar29;
    bVar13 = *pbVar37;
  } while (bVar13 != 0);
LAB_010a08cc:
  iVar18 = (int)plVar51[0x13];
  if (*(int *)((long)plVar51 + 0x9c) <= iVar18) {
    uVar28 = 0x56;
    uVar29 = uVar57;
    goto LAB_0109f980;
  }
  puVar36 = (undefined8 *)(plVar51[0x12] + (long)iVar18 * 0x18);
  *(int *)(plVar51 + 0x13) = iVar18 + 1;
  *(undefined4 *)puVar36 = 0x56;
  *(uint *)((long)puVar36 + 4) = param_3;
  *(int *)(puVar36 + 1) = (int)uVar41;
  goto LAB_0109f964;
switchD_0109f928_caseD_15:
  iVar18 = (int)plVar51[0x13];
  if (*(int *)((long)plVar51 + 0x9c) <= iVar18) {
    uVar28 = 0x49;
    uVar29 = 0;
LAB_0109f97c:
    uVar41 = uVar57;
LAB_0109f980:
    growOp3(plVar51,uVar28,uVar29,uVar41,0);
    return uVar57;
  }
  puVar36 = (undefined8 *)(plVar51[0x12] + (long)iVar18 * 0x18);
  *(int *)(plVar51 + 0x13) = iVar18 + 1;
  *puVar36 = 0x49;
  goto LAB_0109f960;
  while (iVar18 = piVar33[1] + iVar18, iVar18 < (int)puVar30[1]) {
LAB_010a07b8:
    piVar33 = puVar30 + iVar18;
    if (*piVar33 == (int)*(short *)(param_2 + 0x30)) {
      piVar33 = piVar33 + 2;
      goto LAB_010a1208;
    }
  }
LAB_010a07d8:
  piVar33 = (int *)0x0;
LAB_010a1208:
  *puVar30 = 0;
  sqlite3VdbeAppendP4(plVar51,piVar33,0xffffffff);
  return uVar57;
switchD_0109f928_caseD_a9:
  while (((byte)param_2[5] >> 4 & 1) != 0) {
    param_2 = *(char **)(param_2 + 0x10);
  }
  iVar18 = (int)plVar51[0x13];
  bVar15 = *(char *)(*(long *)(param_2 + 8) + 4) == '\0';
  uVar29 = (ulong)bVar15;
  if (*(int *)((long)plVar51 + 0x9c) <= iVar18) {
    uVar28 = 0x46;
    goto LAB_0109f97c;
  }
  puVar36 = (undefined8 *)(plVar51[0x12] + (long)iVar18 * 0x18);
  *(int *)(plVar51 + 0x13) = iVar18 + 1;
  *(undefined4 *)puVar36 = 0x46;
  *(uint *)((long)puVar36 + 4) = (uint)bVar15;
LAB_0109f960:
  *(uint *)(puVar36 + 1) = param_3;
LAB_0109f964:
  *(undefined4 *)((long)puVar36 + 0xc) = 0;
  puVar36[2] = 0;
  return uVar57;
}

