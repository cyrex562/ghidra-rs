
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

ulonglong FUN_140074a40(ulonglong *param_1,byte *param_2,ulonglong param_3)

{
  undefined8 *puVar1;
  char cVar2;
  char cVar3;
  char cVar4;
  char cVar5;
  char cVar6;
  char cVar7;
  char cVar8;
  char cVar9;
  char cVar10;
  char cVar11;
  char cVar12;
  char cVar13;
  char cVar14;
  char cVar15;
  char cVar16;
  ushort uVar17;
  longlong *plVar18;
  undefined4 *puVar19;
  longlong lVar20;
  undefined1 auVar21 [16];
  undefined1 auVar22 [16];
  int iVar23;
  char cVar24;
  undefined2 uVar25;
  uint uVar26;
  undefined4 uVar27;
  int iVar28;
  undefined4 uVar29;
  int iVar30;
  uint uVar31;
  longlong lVar32;
  undefined4 extraout_var_00;
  ulonglong uVar33;
  longlong lVar34;
  double *pdVar35;
  ulonglong uVar36;
  int *piVar37;
  undefined4 extraout_var_01;
  undefined1 (*pauVar38) [16];
  undefined6 extraout_var;
  longlong *plVar39;
  byte bVar40;
  byte bVar41;
  ulonglong *puVar42;
  char *pcVar43;
  byte *pbVar44;
  undefined1 *puVar45;
  char *pcVar46;
  undefined1 uVar47;
  ushort uVar48;
  ulonglong uVar49;
  ushort *puVar50;
  int iVar51;
  byte *pbVar52;
  uint *puVar53;
  uint uVar54;
  ulonglong uVar55;
  longlong lVar56;
  byte bVar57;
  ulonglong uVar58;
  uint uVar59;
  ulonglong uVar60;
  uint *puVar61;
  bool bVar62;
  short sVar63;
  short sVar64;
  short sVar65;
  short sVar66;
  short sVar67;
  short sVar68;
  short sVar69;
  short sVar70;
  short sVar71;
  short sVar72;
  short sVar73;
  short sVar74;
  short sVar75;
  short sVar76;
  short sVar77;
  short sVar78;
  undefined1 auVar79 [16];
  undefined1 auVar80 [16];
  undefined1 local_148 [16];
  undefined1 local_138 [16];
  undefined1 local_128 [16];
  undefined1 local_118 [16];
  undefined8 local_108;
  ulonglong local_100;
  ulonglong local_f8;
  uint local_ec;
  byte *local_e8;
  int local_e0;
  undefined4 local_dc;
  byte *local_d8;
  uint local_cc;
  undefined8 local_c8;
  int local_bc;
  uint *local_b8;
  byte *local_b0;
  ulonglong local_a8;
  char *local_a0;
  byte *local_98;
  int local_8c;
  ulonglong *local_88;
  uint local_7c;
  
  auVar22 = local_128;
  auVar21 = local_148;
  uVar33 = param_3 & 0xffffffff;
  plVar18 = (longlong *)param_1[2];
  local_8c = 0;
  local_bc = 0;
  uVar31 = (uint)param_3;
joined_r0x000140074a8f:
  if (param_2 == (byte *)0x0) goto switchD_140074ab5_caseD_15;
  bVar57 = *param_2;
  uVar59 = (uint)bVar57;
  switch(bVar57) {
  case 0x13:
  case 0x71:
    uVar27 = FUN_140077c70((longlong *)param_1,*(byte **)(param_2 + 0x10),&local_8c);
    iVar28 = (int)plVar18[0x13];
    lVar32 = (longlong)iVar28;
    if (*(int *)((longlong)plVar18 + 0x9c) <= iVar28) {
      uVar31 = 0;
      goto LAB_14007597c;
    }
    *(int *)(plVar18 + 0x13) = iVar28 + 1;
    lVar34 = plVar18[0x12];
    *(byte *)(lVar34 + lVar32 * 0x18) = bVar57;
    *(undefined2 *)(lVar34 + 2 + lVar32 * 0x18) = 0;
    *(undefined4 *)(lVar34 + 4 + lVar32 * 0x18) = uVar27;
    *(uint *)(lVar34 + 8 + lVar32 * 0x18) = uVar31;
    *(undefined4 *)(lVar34 + 0xc + lVar32 * 0x18) = 0;
LAB_140074bdc:
    *(undefined8 *)(lVar34 + 0x10 + lVar32 * 0x18) = 0;
    *(undefined1 *)(lVar34 + 1 + lVar32 * 0x18) = 0;
    break;
  case 0x14:
  case 0x89:
    if (*(char *)(*param_1 + 99) != '\0') {
      return 0;
    }
    if (((bVar57 != 0x89) || ((param_2[5] & 8) == 0)) ||
       (**(int **)(*(longlong *)(param_2 + 0x20) + 0x20) == 1)) {
      iVar28 = FUN_140078d80((longlong *)param_1,(char *)param_2);
      return CONCAT44(extraout_var_00,iVar28);
    }
    if ((int)param_1[6] == 0) {
      FUN_1400117e0((longlong *)param_1);
    }
    break;
  default:
    goto switchD_140074ab5_caseD_15;
  case 0x24:
    uVar36 = FUN_140074a40(param_1,*(byte **)(param_2 + 0x10),uVar33);
    if ((uint)uVar36 != uVar31) {
      FUN_1400534d0((longlong)plVar18,0x4f,(uint)uVar36,uVar31);
    }
    pbVar44 = *(byte **)(param_2 + 8);
    bVar57 = *pbVar44;
    if (bVar57 != 0) {
      uVar59 = 0;
      bVar40 = 0x43;
      goto LAB_140075354;
    }
    uVar59 = 0x43;
    goto LAB_140075d9d;
  case 0x2b:
  case 0x2c:
  case 0x66:
  case 0x67:
  case 0x68:
  case 0x69:
  case 0x6a:
  case 0x6b:
  case 0x6c:
  case 0x6d:
  case 0x6e:
  case 0x6f:
    uVar29 = FUN_140077c70((longlong *)param_1,*(byte **)(param_2 + 0x10),&local_8c);
    uVar27 = FUN_140077c70((longlong *)param_1,*(byte **)(param_2 + 0x18),&local_bc);
    iVar28 = (int)plVar18[0x13];
    lVar32 = (longlong)iVar28;
    if (iVar28 < *(int *)((longlong)plVar18 + 0x9c)) {
      *(int *)(plVar18 + 0x13) = iVar28 + 1;
      lVar34 = plVar18[0x12];
      *(byte *)(lVar34 + lVar32 * 0x18) = bVar57;
      *(undefined2 *)(lVar34 + 2 + lVar32 * 0x18) = 0;
      *(undefined4 *)(lVar34 + 4 + lVar32 * 0x18) = uVar27;
      *(undefined4 *)(lVar34 + 8 + lVar32 * 0x18) = uVar29;
      *(uint *)(lVar34 + 0xc + lVar32 * 0x18) = uVar31;
      goto LAB_140074bdc;
    }
    goto LAB_14007597f;
  case 0x2d:
  case 0xaa:
    uVar59 = bVar57 == 0x2d | 0x34;
    local_c8 = (int *)CONCAT44(local_c8._4_4_,0x80);
    bVar62 = true;
    local_dc = 0;
    goto LAB_140074c43;
  case 0x30:
    FUN_14007a230((longlong *)param_1,(longlong)param_2,uVar31,(undefined *)0x0,0);
    return uVar33;
  case 0x31:
    iVar28 = *(int *)((longlong)param_1 + 0x44);
    *(uint *)((longlong)param_1 + 0x44) = iVar28 - 2U;
    iVar51 = (int)plVar18[0x13];
    lVar32 = (longlong)iVar51;
    if (iVar51 < *(int *)((longlong)plVar18 + 0x9c)) {
      *(int *)(plVar18 + 0x13) = iVar51 + 1;
      lVar34 = plVar18[0x12];
      *(undefined8 *)(lVar34 + lVar32 * 0x18) = 0x49;
      *(uint *)(lVar34 + 8 + lVar32 * 0x18) = uVar31;
      *(undefined4 *)(lVar34 + 0xc + lVar32 * 0x18) = 0;
      *(undefined8 *)(lVar34 + 0x10 + lVar32 * 0x18) = 0;
    }
    else {
      FUN_1400535b0((longlong)plVar18,0x49,0,uVar31,0);
    }
    FUN_140079400(param_1,(longlong *)param_2,(ulonglong)(iVar28 - 1),(ulonglong)(iVar28 - 2U));
    iVar51 = (int)plVar18[0x13];
    lVar32 = (longlong)iVar51;
    if (iVar51 < *(int *)((longlong)plVar18 + 0x9c)) {
      *(int *)(plVar18 + 0x13) = iVar51 + 1;
      lVar34 = plVar18[0x12];
      *(undefined8 *)(lVar34 + lVar32 * 0x18) = 0x100000046;
      *(uint *)(lVar34 + 8 + lVar32 * 0x18) = uVar31;
      *(undefined4 *)(lVar34 + 0xc + lVar32 * 0x18) = 0;
      *(undefined8 *)(lVar34 + 0x10 + lVar32 * 0x18) = 0;
    }
    else {
      FUN_1400535b0((longlong)plVar18,0x46,1,uVar31,0);
    }
    plVar39 = (longlong *)plVar18[3];
    if (*(int *)((longlong)plVar39 + 0x44) + (int)plVar39[9] < 0) {
      FUN_14007fcb0(plVar39,(longlong)plVar18,-iVar28);
      iVar51 = (int)plVar18[0x13];
    }
    else {
      iVar51 = (int)plVar18[0x13];
      *(int *)(plVar39[10] + (longlong)-iVar28 * 4) = iVar51;
    }
    if (iVar51 < *(int *)((longlong)plVar18 + 0x9c)) {
      *(int *)(plVar18 + 0x13) = iVar51 + 1;
      lVar32 = plVar18[0x12];
      lVar34 = (longlong)iVar51;
      *(undefined4 *)(lVar32 + lVar34 * 0x18) = 0x54;
      *(uint *)(lVar32 + 4 + lVar34 * 0x18) = uVar31;
      *(undefined1 (*) [16])(lVar32 + 8 + lVar34 * 0x18) = (undefined1  [16])0x0;
    }
    else {
      FUN_1400535b0((longlong)plVar18,0x54,uVar31,0,0);
    }
    plVar39 = (longlong *)plVar18[3];
    if (*(int *)((longlong)plVar39 + 0x44) + (int)plVar39[9] < 0) {
      FUN_14007fcb0(plVar39,(longlong)plVar18,1 - iVar28);
      return uVar33;
    }
    *(int *)(plVar39[10] + (longlong)(1 - iVar28) * 4) = (int)plVar18[0x13];
    return uVar33;
  case 0x32:
  case 0x33:
    iVar28 = (int)plVar18[0x13];
    lVar32 = (longlong)iVar28;
    if (iVar28 < *(int *)((longlong)plVar18 + 0x9c)) {
      *(int *)(plVar18 + 0x13) = iVar28 + 1;
      lVar34 = plVar18[0x12];
      *(undefined8 *)(lVar34 + lVar32 * 0x18) = 0x100000046;
      *(uint *)(lVar34 + 8 + lVar32 * 0x18) = uVar31;
      *(undefined4 *)(lVar34 + 0xc + lVar32 * 0x18) = 0;
      *(undefined8 *)(lVar34 + 0x10 + lVar32 * 0x18) = 0;
    }
    else {
      FUN_1400535b0((longlong)plVar18,0x46,1,uVar31,0);
    }
    uVar27 = FUN_140077c70((longlong *)param_1,*(byte **)(param_2 + 0x10),&local_8c);
    iVar28 = (int)plVar18[0x13];
    if (iVar28 < *(int *)((longlong)plVar18 + 0x9c)) {
      lVar34 = (longlong)iVar28;
      *(int *)(plVar18 + 0x13) = iVar28 + 1;
      lVar32 = plVar18[0x12];
      *(byte *)(lVar32 + lVar34 * 0x18) = bVar57;
      *(undefined2 *)(lVar32 + 2 + lVar34 * 0x18) = 0;
      *(undefined4 *)(lVar32 + 4 + lVar34 * 0x18) = uVar27;
      *(undefined1 *)(lVar32 + 1 + lVar34 * 0x18) = 0;
      *(undefined1 (*) [16])(lVar32 + 8 + lVar34 * 0x18) = (undefined1  [16])0x0;
    }
    else {
      iVar28 = FUN_1400535b0((longlong)plVar18,bVar57,uVar27,0,0);
    }
    iVar51 = (int)plVar18[0x13];
    lVar32 = (longlong)iVar51;
    if (iVar51 < *(int *)((longlong)plVar18 + 0x9c)) {
      *(int *)(plVar18 + 0x13) = iVar51 + 1;
      lVar34 = plVar18[0x12];
      *(undefined8 *)(lVar34 + lVar32 * 0x18) = 0x46;
      *(uint *)(lVar34 + 8 + lVar32 * 0x18) = uVar31;
      *(undefined4 *)(lVar34 + 0xc + lVar32 * 0x18) = 0;
      *(undefined8 *)(lVar34 + 0x10 + lVar32 * 0x18) = 0;
    }
    else {
      FUN_1400535b0((longlong)plVar18,0x46,0,uVar31,0);
    }
    iVar51 = (int)plVar18[0x13];
    if (*(char *)(*plVar18 + 99) == '\0') {
      iVar30 = iVar51 + -1;
      if (-1 < iVar28) {
        iVar30 = iVar28;
      }
      *(int *)((longlong)iVar30 * 0x18 + plVar18[0x12] + 8) = iVar51;
    }
    else {
      DAT_14011eb70 = iVar51;
    }
    break;
  case 0x34:
  case 0x35:
  case 0x36:
  case 0x37:
  case 0x38:
  case 0x39:
    bVar62 = false;
    local_dc = 0x400fb701;
    local_c8 = (int *)((ulonglong)local_c8._4_4_ << 0x20);
LAB_140074c43:
    pbVar44 = *(byte **)(param_2 + 0x10);
    bVar57 = *pbVar44;
    bVar40 = bVar57;
    if (bVar57 == 0xaf) {
      bVar40 = pbVar44[2];
    }
    pbVar52 = pbVar44;
    local_d8 = pbVar44;
    if (bVar40 == 0xb0) {
LAB_140074c6f:
      if (1 < **(int **)(pbVar52 + 0x20)) {
        bVar40 = bVar57;
        if (bVar57 == 0xaf) {
          bVar40 = pbVar44[2];
        }
        uVar33 = param_3 & 0xffffffff;
        pbVar52 = pbVar44;
        if (bVar40 == 0xb0) {
LAB_140074d2e:
          iVar28 = **(int **)(pbVar52 + 0x20);
        }
        else {
          iVar28 = 1;
          if (bVar40 == 0x89) {
            pbVar52 = *(byte **)(pbVar44 + 0x20);
            goto LAB_140074d2e;
          }
        }
        local_e8 = *(byte **)(param_2 + 0x18);
        iVar51 = *(int *)((longlong)param_1 + 0x44) + -1;
        *(int *)((longlong)param_1 + 0x44) = iVar51;
        if ((int)param_1[6] != 0) break;
        bVar41 = *local_e8;
        bVar40 = bVar41;
        if (bVar41 == 0xaf) {
          bVar40 = local_e8[2];
        }
        pbVar52 = local_e8;
        if (bVar40 == 0xb0) {
LAB_140074d88:
          iVar30 = **(int **)(pbVar52 + 0x20);
        }
        else {
          iVar30 = 1;
          if (bVar40 == 0x89) {
            pbVar52 = *(byte **)(local_e8 + 0x20);
            goto LAB_140074d88;
          }
        }
        local_7c = uVar31;
        if (iVar28 != iVar30) {
switchD_140074ab5_caseD_b0:
          uVar33 = param_3 & 0xffffffff;
          FUN_1400117e0((longlong *)param_1);
          break;
        }
        local_cc = *(uint *)(param_2 + 4);
        uVar26 = 0x38;
        if (uVar59 != 0x37) {
          uVar26 = uVar59;
        }
        uVar54 = 0x36;
        if (uVar59 != 0x39) {
          uVar54 = uVar26;
        }
        uVar26 = 0x35;
        if (uVar59 != 0x34) {
          uVar26 = uVar54;
        }
        local_88 = (ulonglong *)CONCAT44(local_88._4_4_,uVar26);
        local_ec = uVar59;
        if (bVar57 == 0x89) {
          uVar26 = FUN_140078d80((longlong *)param_1,(char *)pbVar44);
          bVar41 = *local_e8;
          local_100 = (ulonglong)uVar26;
        }
        else {
          local_100 = 0;
        }
        local_cc = local_cc >> 9;
        if (bVar41 == 0x89) {
          uVar26 = FUN_140078d80((longlong *)param_1,(char *)local_e8);
          local_f8 = (ulonglong)uVar26;
        }
        else {
          local_f8 = 0;
        }
        local_cc = local_cc & 1;
        FUN_1400534d0((longlong)plVar18,0x46,1,uVar31);
        uVar33 = 8;
        local_b8 = (uint *)CONCAT44(local_b8._4_4_,iVar51);
        local_b0 = (byte *)0x0;
        pcVar46 = (char *)0;
        local_7c = uVar31;
        goto LAB_140075fe2;
      }
    }
    else if (bVar40 == 0x89) {
      pbVar52 = *(byte **)(pbVar44 + 0x20);
      goto LAB_140074c6f;
    }
    local_7c = uVar31;
    uVar27 = FUN_140077c70((longlong *)param_1,pbVar44,&local_8c);
    uVar31 = FUN_140077c70((longlong *)param_1,*(byte **)(param_2 + 0x18),&local_bc);
    iVar28 = (int)plVar18[0x13];
    lVar32 = (longlong)iVar28;
    if (iVar28 < *(int *)((longlong)plVar18 + 0x9c)) {
      *(int *)(plVar18 + 0x13) = iVar28 + 1;
      lVar34 = plVar18[0x12];
      *(undefined8 *)(lVar34 + lVar32 * 0x18) = 0x100000046;
      *(uint *)(lVar34 + 8 + lVar32 * 0x18) = local_7c;
      *(undefined4 *)(lVar34 + 0xc + lVar32 * 0x18) = 0;
      *(undefined8 *)(lVar34 + 0x10 + lVar32 * 0x18) = 0;
    }
    else {
      FUN_1400535b0((longlong)plVar18,0x46,1,local_7c,0);
    }
    FUN_140077d90(param_1,local_d8,*(byte **)(param_2 + 0x18),(ulonglong)uVar59,uVar27,uVar31,
                  (int)plVar18[0x13] + 2,(byte)local_c8,*(uint *)(param_2 + 4) >> 9 & 1);
    iVar28 = (int)plVar18[0x13];
    lVar32 = (longlong)iVar28;
    if (bVar62) {
      uVar33 = (ulonglong)local_7c;
      if (iVar28 < *(int *)((longlong)plVar18 + 0x9c)) {
        *(int *)(plVar18 + 0x13) = iVar28 + 1;
        lVar34 = plVar18[0x12];
        *(undefined8 *)(lVar34 + lVar32 * 0x18) = 0x46;
        *(uint *)(lVar34 + 8 + lVar32 * 0x18) = local_7c;
        *(undefined4 *)(lVar34 + 0xc + lVar32 * 0x18) = 0;
        *(undefined8 *)(lVar34 + 0x10 + lVar32 * 0x18) = 0;
        break;
      }
      uVar31 = 0;
      bVar57 = 0x46;
      uVar27 = 0;
    }
    else {
      uVar33 = (ulonglong)local_7c;
      if (iVar28 < *(int *)((longlong)plVar18 + 0x9c)) {
        *(int *)(plVar18 + 0x13) = iVar28 + 1;
        lVar34 = plVar18[0x12];
        *(undefined4 *)(lVar34 + lVar32 * 0x18) = 0x5a;
        *(undefined4 *)(lVar34 + 4 + lVar32 * 0x18) = uVar27;
        *(uint *)(lVar34 + 8 + lVar32 * 0x18) = local_7c;
        *(uint *)(lVar34 + 0xc + lVar32 * 0x18) = uVar31;
        *(undefined8 *)(lVar34 + 0x10 + lVar32 * 0x18) = 0;
        break;
      }
      bVar57 = 0x5a;
    }
LAB_14007597c:
    uVar29 = (undefined4)uVar33;
LAB_14007597f:
    FUN_1400535b0((longlong)plVar18,bVar57,uVar27,uVar29,uVar31);
    break;
  case 0x47:
    uVar36 = param_1[0x15];
    if ((uVar36 == 0) && (*(char *)((longlong)param_1 + 0x1e) == '\0')) {
      FUN_1400117e0((longlong *)param_1);
      return 0;
    }
    bVar57 = param_2[1];
    if (bVar57 == 4) {
      FUN_140073cc0(plVar18,0x45,0,4,0,*(longlong **)(param_2 + 8),0);
    }
    else {
      if (bVar57 == 2) {
        puVar42 = (ulonglong *)param_1[0x14];
        if ((ulonglong *)param_1[0x14] == (ulonglong *)0x0) {
          puVar42 = param_1;
        }
        *(undefined1 *)((longlong)puVar42 + 0x21) = 1;
      }
      uVar27 = 0x713;
      if (uVar36 == 0) {
        uVar27 = 1;
      }
      FUN_14007aaa0((longlong *)param_1,uVar27,(int)(char)bVar57,*(longlong **)(param_2 + 8),'\0',0)
      ;
    }
    break;
  case 0x4d:
    lVar32 = *(longlong *)(param_2 + 0x40);
    uVar17 = *(ushort *)(param_2 + 0x30);
    uVar36 = (ulonglong)(short)uVar17;
    uVar48 = uVar17;
    if (((longlong)uVar36 < 0) || ((*(uint *)(lVar32 + 0x30) & 0x20) == 0)) goto LAB_140076de1;
    lVar34 = *(longlong *)(lVar32 + 8);
    uVar59 = (uint)(short)uVar17;
    if (uVar17 == 0) {
      uVar48 = 0;
      goto LAB_140076dcc;
    }
    if (uVar17 < 4) {
      uVar60 = 0;
      uVar48 = 0;
      goto LAB_140076da0;
    }
    if (uVar17 < 0x10) {
      uVar48 = 0;
      uVar49 = 0;
      goto LAB_140076d1f;
    }
    uVar60 = (ulonglong)(uVar59 & 0x7ff0);
    sVar63 = 0;
    sVar64 = 0;
    sVar66 = 0;
    sVar65 = 0;
    sVar67 = 0;
    sVar68 = 0;
    sVar69 = 0;
    sVar70 = 0;
    lVar56 = 0;
    sVar71 = 0;
    sVar72 = 0;
    sVar73 = 0;
    sVar74 = 0;
    sVar75 = 0;
    sVar76 = 0;
    sVar77 = 0;
    sVar78 = 0;
    do {
      sVar71 = sVar71 + ((*(ushort *)(lVar34 + 0x12 + lVar56) ^ 0xffff) >> 5 & 1);
      sVar72 = sVar72 + ((*(ushort *)(lVar34 + 0x2a + lVar56) ^ 0xffff) >> 5 & 1);
      sVar73 = sVar73 + ((*(ushort *)(lVar34 + 0x42 + lVar56) ^ 0xffff) >> 5 & 1);
      sVar74 = sVar74 + ((*(ushort *)(lVar34 + 0x5a + lVar56) ^ 0xffff) >> 5 & 1);
      sVar75 = sVar75 + ((*(ushort *)(lVar34 + 0x72 + lVar56) ^ 0xffff) >> 5 & 1);
      sVar76 = sVar76 + ((*(ushort *)(lVar34 + 0x8a + lVar56) ^ 0xffff) >> 5 & 1);
      sVar77 = sVar77 + ((*(ushort *)(lVar34 + 0xa2 + lVar56) ^ 0xffff) >> 5 & 1);
      sVar78 = sVar78 + ((*(ushort *)(lVar34 + 0xba + lVar56) ^ 0xffff) >> 5 & 1);
      sVar63 = sVar63 + ((*(ushort *)(lVar34 + 0xd2 + lVar56) ^ 0xffff) >> 5 & 1);
      sVar64 = sVar64 + ((*(ushort *)(lVar34 + 0xea + lVar56) ^ 0xffff) >> 5 & 1);
      sVar66 = sVar66 + ((*(ushort *)(lVar34 + 0x102 + lVar56) ^ 0xffff) >> 5 & 1);
      sVar65 = sVar65 + ((*(ushort *)(lVar34 + 0x11a + lVar56) ^ 0xffff) >> 5 & 1);
      sVar67 = sVar67 + ((*(ushort *)(lVar34 + 0x132 + lVar56) ^ 0xffff) >> 5 & 1);
      sVar68 = sVar68 + ((*(ushort *)(lVar34 + 0x14a + lVar56) ^ 0xffff) >> 5 & 1);
      sVar69 = sVar69 + ((*(ushort *)(lVar34 + 0x162 + lVar56) ^ 0xffff) >> 5 & 1);
      sVar70 = sVar70 + ((*(ushort *)(lVar34 + 0x17a + lVar56) ^ 0xffff) >> 5 & 1);
      lVar56 = lVar56 + 0x180;
    } while ((ulonglong)((short)uVar17 * 8 & 0x3ff80) * 3 != lVar56);
    uVar48 = sVar70 + sVar78 + sVar65 + sVar74 + sVar68 + sVar76 + sVar64 + sVar72 +
             sVar69 + sVar77 + sVar66 + sVar73 + sVar67 + sVar75 + sVar63 + sVar71;
    if ((uVar59 & 0x7ff0) != uVar59) {
      uVar49 = uVar60;
      if ((uVar36 & 0xc) != 0) {
LAB_140076d1f:
        uVar60 = (ulonglong)(uVar59 & 0x7ffc);
        sVar63 = 0;
        sVar64 = 0;
        sVar66 = 0;
        puVar50 = (ushort *)(lVar34 + uVar49 * 0x18 + 0x5a);
        lVar56 = uVar49 - uVar60;
        do {
          uVar48 = uVar48 + ((puVar50[-0x24] ^ 0xffff) >> 5 & 1);
          sVar63 = sVar63 + ((puVar50[-0x18] ^ 0xffff) >> 5 & 1);
          sVar64 = sVar64 + ((puVar50[-0xc] ^ 0xffff) >> 5 & 1);
          sVar66 = sVar66 + ((*puVar50 ^ 0xffff) >> 5 & 1);
          puVar50 = puVar50 + 0x30;
          lVar56 = lVar56 + 4;
        } while (lVar56 != 0);
        uVar48 = sVar66 + sVar63 + sVar64 + uVar48;
        if ((uVar59 & 0x7ffc) == uVar59) goto LAB_140076dcc;
      }
LAB_140076da0:
      lVar56 = uVar36 - uVar60;
      pbVar44 = (byte *)(lVar34 + uVar60 * 0x18 + 0x12);
      do {
        uVar48 = uVar48 + ((*pbVar44 & 0x20) == 0);
        pbVar44 = pbVar44 + 0x18;
        lVar56 = lVar56 + -1;
      } while (lVar56 != 0);
    }
LAB_140076dcc:
    if ((*(byte *)(lVar34 + 0x12 + uVar36 * 0x18) & 0x20) != 0) {
      uVar48 = (uVar17 - uVar48) + *(short *)(lVar32 + 0x38);
    }
LAB_140076de1:
    iVar51 = (*(short *)(lVar32 + 0x36) + 1) * *(int *)(param_2 + 0x2c) + 1 + (int)(short)uVar48;
    iVar28 = (int)plVar18[0x13];
    lVar34 = (longlong)iVar28;
    if (iVar28 < *(int *)((longlong)plVar18 + 0x9c)) {
      *(int *)(plVar18 + 0x13) = iVar28 + 1;
      lVar56 = plVar18[0x12];
      *(undefined4 *)(lVar56 + lVar34 * 0x18) = 0x9b;
      *(int *)(lVar56 + 4 + lVar34 * 0x18) = iVar51;
      *(uint *)(lVar56 + 8 + lVar34 * 0x18) = uVar31;
      *(undefined4 *)(lVar56 + 0xc + lVar34 * 0x18) = 0;
      *(undefined8 *)(lVar56 + 0x10 + lVar34 * 0x18) = 0;
    }
    else {
      FUN_1400535b0((longlong)plVar18,0x9b,iVar51,uVar31,0);
    }
    if ((-1 < (short)uVar17) && (*(char *)(*(longlong *)(lVar32 + 8) + 0xc + uVar36 * 0x18) == 'E'))
    {
      FUN_140073be0((longlong)plVar18,0x55,uVar31);
    }
    break;
  case 0x70:
  case 0xad:
  case 0xb4:
    goto switchD_140074ab5_caseD_70;
  case 0x74:
    plVar39 = *(longlong **)(param_2 + 8);
    iVar28 = (int)plVar18[0x13];
    if (iVar28 < *(int *)((longlong)plVar18 + 0x9c)) {
      lVar34 = (longlong)iVar28;
      *(int *)(plVar18 + 0x13) = iVar28 + 1;
      lVar32 = plVar18[0x12];
      *(undefined8 *)(lVar32 + lVar34 * 0x18) = 0x74;
      *(uint *)(lVar32 + 8 + lVar34 * 0x18) = uVar31;
      *(undefined4 *)(lVar32 + 0xc + lVar34 * 0x18) = 0;
      *(undefined8 *)(lVar32 + 0x10 + lVar34 * 0x18) = 0;
    }
    else {
      iVar28 = FUN_1400535b0((longlong)plVar18,0x74,0,uVar31,0);
    }
    if (*(char *)(*plVar18 + 99) != '\0') {
      return uVar33;
    }
    if (iVar28 < 0) {
      iVar28 = (int)plVar18[0x13] + -1;
    }
    FUN_1400537b0(plVar18,(longlong)iVar28 * 0x18 + plVar18[0x12],plVar39,0);
    return uVar33;
  case 0x98:
    pbVar44 = *(byte **)(param_2 + 8);
    if (pbVar44 == (byte *)0x0) {
      return uVar33;
    }
    uVar59 = FUN_1400d1d60((longlong)pbVar44);
    FUN_140033c30(pbVar44,(double *)local_148,uVar59 & 0x3fffffff,1);
    pdVar35 = (double *)FUN_14001cfd0(*plVar18,8);
    if (pdVar35 != (double *)0x0) {
      *pdVar35 = (double)local_148._0_8_;
    }
    uVar59 = 0xfffffff3;
    uVar47 = 0x98;
    iVar28 = 0;
    goto LAB_140075ebb;
  case 0x99:
    lVar32 = *(longlong *)(param_2 + 8);
    uVar59 = FUN_1400d1d60(lVar32 + 2U);
    uVar59 = uVar59 & 0x3fffffff;
    iVar28 = (int)((uVar59 - ((int)(uVar59 - 1) >> 0x1f)) + -1) >> 1;
    pdVar35 = (double *)FUN_14001cfd0(*plVar18,(ulonglong)(iVar28 + 1));
    auVar22 = _DAT_1400fb7e0;
    auVar21 = _DAT_1400fb7d0;
    if (pdVar35 == (double *)0x0) goto LAB_140075e9b;
    if (uVar59 < 3) {
      uVar36 = 0;
      goto LAB_140075e96;
    }
    uVar60 = (ulonglong)(uVar59 - 2);
    uVar36 = 2;
    if (2 < uVar60) {
      uVar36 = uVar60;
    }
    if ((uVar59 - 2 < 0x1f) ||
       ((pdVar35 < (double *)((uVar60 - 1 & 0xfffffffffffffffe) + lVar32 + 4) &&
        (lVar32 + 2U < (longlong)pdVar35 + (uVar60 - 1 >> 1) + 1)))) {
      uVar49 = 0;
      goto LAB_140075498;
    }
    uVar55 = (uVar36 - 1 >> 1) + 1;
    uVar36 = uVar55 & 0xfffffffffffffff0;
    uVar49 = uVar36 * 2;
    uVar58 = 0;
    do {
      cVar24 = *(char *)(lVar32 + 0x20 + uVar58 * 2);
      cVar2 = *(char *)(lVar32 + 0x1e + uVar58 * 2);
      cVar3 = *(char *)(lVar32 + 0x1c + uVar58 * 2);
      cVar4 = *(char *)(lVar32 + 0x1a + uVar58 * 2);
      cVar5 = *(char *)(lVar32 + 0x18 + uVar58 * 2);
      cVar6 = *(char *)(lVar32 + 0x16 + uVar58 * 2);
      cVar7 = *(char *)(lVar32 + 0x14 + uVar58 * 2);
      cVar8 = *(char *)(lVar32 + 0x12 + uVar58 * 2);
      cVar9 = *(char *)(lVar32 + 0x10 + uVar58 * 2);
      cVar10 = *(char *)(lVar32 + 0xe + uVar58 * 2);
      cVar11 = *(char *)(lVar32 + 0xc + uVar58 * 2);
      cVar12 = *(char *)(lVar32 + 10 + uVar58 * 2);
      cVar13 = *(char *)(lVar32 + 8 + uVar58 * 2);
      cVar14 = *(char *)(lVar32 + 6 + uVar58 * 2);
      cVar15 = *(char *)(lVar32 + 4 + uVar58 * 2);
      cVar16 = *(char *)(lVar32 + 2 + uVar58 * 2);
      auVar79[0] = (-((char)(cVar16 * '\x02') < '\0') & 9U) + cVar16;
      auVar79[1] = (-((char)(cVar15 * '\x02') < '\0') & 9U) + cVar15;
      auVar79[2] = (-((char)(cVar14 * '\x02') < '\0') & 9U) + cVar14;
      auVar79[3] = (-((char)(cVar13 * '\x02') < '\0') & 9U) + cVar13;
      auVar79[4] = (-((char)(cVar12 * '\x02') < '\0') & 9U) + cVar12;
      auVar79[5] = (-((char)(cVar11 * '\x02') < '\0') & 9U) + cVar11;
      auVar79[6] = (-((char)(cVar10 * '\x02') < '\0') & 9U) + cVar10;
      auVar79[7] = (-((char)(cVar9 * '\x02') < '\0') & 9U) + cVar9;
      auVar79[8] = (-((char)(cVar8 * '\x02') < '\0') & 9U) + cVar8;
      auVar79[9] = (-((char)(cVar7 * '\x02') < SUB161((undefined1  [16])0x0,9)) & 9U) + cVar7;
      auVar79[10] = (-((char)(cVar6 * '\x02') < SUB161((undefined1  [16])0x0,10)) & 9U) + cVar6;
      auVar79[0xb] = (-((char)(cVar5 * '\x02') < SUB161((undefined1  [16])0x0,0xb)) & 9U) + cVar5;
      auVar79[0xc] = (-((char)(cVar4 * '\x02') < SUB161((undefined1  [16])0x0,0xc)) & 9U) + cVar4;
      auVar79[0xd] = (-((char)(cVar3 * '\x02') < SUB161((undefined1  [16])0x0,0xd)) & 9U) + cVar3;
      auVar79[0xe] = (-((char)(cVar2 * '\x02') < SUB161((undefined1  [16])0x0,0xe)) & 9U) + cVar2;
      auVar79[0xf] = (-((char)(cVar24 * '\x02') < SUB161((undefined1  [16])0x0,0xf)) & 9U) + cVar24;
      auVar79 = psllw(auVar79,4);
      cVar24 = *(char *)(lVar32 + 0x21 + uVar58 * 2);
      cVar2 = *(char *)(lVar32 + 0x1f + uVar58 * 2);
      cVar3 = *(char *)(lVar32 + 0x1d + uVar58 * 2);
      cVar4 = *(char *)(lVar32 + 0x1b + uVar58 * 2);
      cVar5 = *(char *)(lVar32 + 0x19 + uVar58 * 2);
      cVar6 = *(char *)(lVar32 + 0x17 + uVar58 * 2);
      cVar7 = *(char *)(lVar32 + 0x15 + uVar58 * 2);
      cVar8 = *(char *)(lVar32 + 0x13 + uVar58 * 2);
      cVar9 = *(char *)(lVar32 + 0x11 + uVar58 * 2);
      cVar10 = *(char *)(lVar32 + 0xf + uVar58 * 2);
      cVar11 = *(char *)(lVar32 + 0xd + uVar58 * 2);
      cVar12 = *(char *)(lVar32 + 0xb + uVar58 * 2);
      cVar13 = *(char *)(lVar32 + 9 + uVar58 * 2);
      cVar14 = *(char *)(lVar32 + 7 + uVar58 * 2);
      cVar15 = *(char *)(lVar32 + 5 + uVar58 * 2);
      cVar16 = *(char *)(lVar32 + 3 + uVar58 * 2);
      auVar80[0] = (-((char)(cVar16 * '\x02') < '\0') & 9U) + cVar16;
      auVar80[1] = (-((char)(cVar15 * '\x02') < '\0') & 9U) + cVar15;
      auVar80[2] = (-((char)(cVar14 * '\x02') < '\0') & 9U) + cVar14;
      auVar80[3] = (-((char)(cVar13 * '\x02') < '\0') & 9U) + cVar13;
      auVar80[4] = (-((char)(cVar12 * '\x02') < '\0') & 9U) + cVar12;
      auVar80[5] = (-((char)(cVar11 * '\x02') < '\0') & 9U) + cVar11;
      auVar80[6] = (-((char)(cVar10 * '\x02') < '\0') & 9U) + cVar10;
      auVar80[7] = (-((char)(cVar9 * '\x02') < '\0') & 9U) + cVar9;
      auVar80[8] = (-((char)(cVar8 * '\x02') < '\0') & 9U) + cVar8;
      auVar80[9] = (-((char)(cVar7 * '\x02') < SUB161((undefined1  [16])0x0,9)) & 9U) + cVar7;
      auVar80[10] = (-((char)(cVar6 * '\x02') < SUB161((undefined1  [16])0x0,10)) & 9U) + cVar6;
      auVar80[0xb] = (-((char)(cVar5 * '\x02') < SUB161((undefined1  [16])0x0,0xb)) & 9U) + cVar5;
      auVar80[0xc] = (-((char)(cVar4 * '\x02') < SUB161((undefined1  [16])0x0,0xc)) & 9U) + cVar4;
      auVar80[0xd] = (-((char)(cVar3 * '\x02') < SUB161((undefined1  [16])0x0,0xd)) & 9U) + cVar3;
      auVar80[0xe] = (-((char)(cVar2 * '\x02') < SUB161((undefined1  [16])0x0,0xe)) & 9U) + cVar2;
      auVar80[0xf] = (-((char)(cVar24 * '\x02') < SUB161((undefined1  [16])0x0,0xf)) & 9U) + cVar24;
      *(undefined1 (*) [16])((longlong)pdVar35 + (uVar58 & 0x7ffffffffffffff0)) =
           auVar80 & auVar22 | auVar79 & auVar21;
      uVar58 = uVar58 + 0x10;
    } while (uVar36 != uVar58);
    if (uVar55 != uVar36) {
LAB_140075498:
      uVar36 = (uVar49 + 2 >> 1) - 1;
      pbVar44 = (byte *)((longlong)pdVar35 + (uVar49 >> 1));
      do {
        cVar24 = *(char *)(lVar32 + 2 + uVar49);
        cVar2 = *(char *)(lVar32 + 3 + uVar49);
        *pbVar44 = ((char)(cVar2 * '\x02') >> 7 & 9U) + cVar2 & 0xf |
                   (((char)(cVar24 * '\x02') >> 7 & 9U) + cVar24) * '\x10';
        uVar49 = uVar49 + 2;
        uVar36 = uVar36 + 1;
        pbVar44 = pbVar44 + 1;
      } while (uVar49 < uVar60);
    }
LAB_140075e96:
    *(undefined1 *)((longlong)pdVar35 + uVar36) = 0;
LAB_140075e9b:
    uVar59 = 0xfffffff9;
    uVar47 = 0x4b;
LAB_140075ebb:
    FUN_140073cc0(plVar18,uVar47,iVar28,uVar31,0,(longlong *)pdVar35,uVar59);
    return uVar33;
  case 0x9a:
    iVar28 = 0;
    goto LAB_14007562a;
  case 0x9b:
    sVar63 = *(short *)(param_2 + 0x30);
    iVar28 = (int)plVar18[0x13];
    lVar32 = (longlong)iVar28;
    if (iVar28 < *(int *)((longlong)plVar18 + 0x9c)) {
      *(int *)(plVar18 + 0x13) = iVar28 + 1;
      lVar34 = plVar18[0x12];
      *(undefined4 *)(lVar34 + lVar32 * 0x18) = 0x4c;
      *(int *)(lVar34 + 4 + lVar32 * 0x18) = (int)sVar63;
      *(uint *)(lVar34 + 8 + lVar32 * 0x18) = uVar31;
      *(undefined4 *)(lVar34 + 0xc + lVar32 * 0x18) = 0;
      *(undefined8 *)(lVar34 + 0x10 + lVar32 * 0x18) = 0;
    }
    else {
      FUN_1400535b0((longlong)plVar18,0x4c,(int)sVar63,uVar31,0);
    }
    if (*(char *)(*(longlong *)(param_2 + 8) + 1) == '\0') {
      return uVar33;
    }
    puVar19 = (undefined4 *)param_1[0x24];
    if (puVar19 == (undefined4 *)0x0) goto LAB_140075c8b;
    iVar28 = 2;
    goto LAB_140075c71;
  case 0x9c:
    uVar36 = *param_1;
    piVar37 = *(int **)(param_2 + 0x20);
    iVar28 = *piVar37;
    uVar60 = (ulonglong)iVar28;
    iVar51 = *(int *)((longlong)param_1 + 0x44) + -1;
    local_b0 = (byte *)CONCAT44(local_b0._4_4_,iVar51);
    *(int *)((longlong)param_1 + 0x44) = iVar51;
    local_a0 = *(char **)(param_2 + 0x10);
    local_c8 = piVar37;
    local_b8 = (uint *)uVar36;
    if (local_a0 == (char *)0x0) {
      local_88 = (ulonglong *)0x0;
      local_98 = (byte *)0x0;
      local_7c = uVar31;
    }
    else {
      pbVar44 = (byte *)FUN_14007fd20(uVar36,local_a0,0,(undefined8 *)0x0);
      if (*(char *)(uVar36 + 99) != '\0') {
        if (pbVar44 != (byte *)0x0) {
          FUN_14004fd70(uVar36,(char *)pbVar44);
        }
        break;
      }
      local_7c = uVar31;
      uVar31 = FUN_14007a500((longlong *)param_1,pbVar44,&local_8c);
      FUN_14007a4b0(pbVar44,uVar31);
      local_118 = (undefined1  [16])0x0;
      local_128 = (undefined1  [16])0x0;
      local_108 = 0;
      local_148._1_15_ = SUB1615((undefined1  [16])0x0,1);
      local_148[0] = 0x35;
      local_138._8_8_ = 0;
      local_138._0_8_ = pbVar44;
      local_88 = (ulonglong *)local_148;
      local_98 = pbVar44;
    }
    local_8c = 0;
    local_a8 = uVar60 - 1;
    local_d8 = (byte *)uVar60;
    if (1 < iVar28) {
      piVar37 = local_c8 + 10;
      iVar28 = 0;
      pcVar46 = local_a0;
      do {
        puVar42 = *(ulonglong **)(piVar37 + -8);
        if (pcVar46 != (char *)0x0) {
          local_138._8_8_ = puVar42;
          puVar42 = local_88;
        }
        iVar51 = *(int *)((longlong)param_1 + 0x44);
        uVar31 = iVar51 - 1;
        *(uint *)((longlong)param_1 + 0x44) = uVar31;
        local_88 = puVar42;
        FUN_14007a650(param_1,(byte *)puVar42,(ulonglong)uVar31,0x10);
        uVar31 = local_7c;
        if (param_1[2] != 0) {
          pbVar44 = *(byte **)piVar37;
          uVar33 = FUN_140074a40(param_1,pbVar44,(ulonglong)local_7c);
          pcVar46 = local_a0;
          uVar59 = (uint)uVar33;
          if (uVar59 != uVar31) {
            if ((pbVar44 == (byte *)0x0) || (uVar47 = 0x4e, (pbVar44[6] & 0x20) == 0)) {
              uVar47 = 0x4f;
            }
            uVar33 = param_1[2];
            iVar30 = *(int *)(uVar33 + 0x98);
            lVar32 = (longlong)iVar30;
            if (iVar30 < *(int *)(uVar33 + 0x9c)) {
              *(int *)(uVar33 + 0x98) = iVar30 + 1;
              lVar34 = *(longlong *)(uVar33 + 0x90);
              *(undefined1 *)(lVar34 + lVar32 * 0x18) = uVar47;
              *(undefined2 *)(lVar34 + 2 + lVar32 * 0x18) = 0;
              *(uint *)(lVar34 + 4 + lVar32 * 0x18) = uVar59;
              *(uint *)(lVar34 + 8 + lVar32 * 0x18) = local_7c;
              *(undefined4 *)(lVar34 + 0xc + lVar32 * 0x18) = 0;
              *(undefined8 *)(lVar34 + 0x10 + lVar32 * 0x18) = 0;
              *(undefined1 *)(lVar34 + 1 + lVar32 * 0x18) = 0;
            }
            else {
              FUN_1400535b0(uVar33,uVar47,uVar59,local_7c,0);
            }
          }
        }
        iVar30 = (int)plVar18[0x13];
        lVar32 = (longlong)iVar30;
        if (iVar30 < *(int *)((longlong)plVar18 + 0x9c)) {
          *(int *)(plVar18 + 0x13) = iVar30 + 1;
          lVar34 = plVar18[0x12];
          *(undefined8 *)(lVar34 + lVar32 * 0x18) = 0xb;
          *(uint *)(lVar34 + 8 + lVar32 * 0x18) = (uint)local_b0;
          *(undefined4 *)(lVar34 + 0xc + lVar32 * 0x18) = 0;
          *(undefined8 *)(lVar34 + 0x10 + lVar32 * 0x18) = 0;
        }
        else {
          FUN_1400535b0((longlong)plVar18,0xb,0,(uint)local_b0,0);
        }
        plVar39 = (longlong *)plVar18[3];
        iVar51 = -iVar51;
        if (*(int *)((longlong)plVar39 + 0x44) + (int)plVar39[9] < 0) {
          FUN_14007fcb0(plVar39,(longlong)plVar18,iVar51);
        }
        else {
          *(int *)(plVar39[10] + (longlong)iVar51 * 4) = (int)plVar18[0x13];
        }
        piVar37 = piVar37 + 0x10;
        iVar28 = iVar28 + 2;
      } while (iVar28 < (int)local_a8);
    }
    uVar31 = local_7c;
    if (((ulonglong)local_d8 & 1) == 0) {
      FUN_1400534d0((longlong)plVar18,0x49,0,local_7c);
    }
    else {
      FUN_1400740c0((longlong)param_1,*(longlong *)(local_c8 + local_a8 * 8 + 2),local_7c);
    }
    uVar33 = (ulonglong)uVar31;
    if (local_98 != (byte *)0x0) {
      FUN_14004fd70((longlong)local_b8,(char *)local_98);
    }
    iVar28 = (int)plVar18[0x13];
    if (*(char *)(*plVar18 + 99) == '\0') {
      pcVar46 = (char *)(plVar18[0x12] + (longlong)iVar28 * 0x18 + -0x18);
    }
    else {
      pcVar46 = &DAT_14011eb68;
    }
    if ((*pcVar46 == 'N') && (0 < iVar28)) {
      *(undefined2 *)(plVar18[0x12] + -0x16 + (longlong)iVar28 * 0x18) = 1;
    }
    FUN_14007a1f0((longlong)plVar18,(uint)local_b0);
    break;
  case 0xa6:
switchD_140074ab5_caseD_a6:
    if ((param_2[4] & 8) != 0) {
      uVar33 = FUN_140074a40(param_1,*(byte **)(param_2 + 0x10),uVar33);
      lVar32 = *(longlong *)(param_2 + 0x40);
      if (lVar32 == 0) {
        pbVar44 = param_2 + 1;
      }
      else {
        sVar63 = *(short *)(param_2 + 0x30);
        bVar57 = 0x44;
        if (((longlong)sVar63 < 0) || (*(short *)(lVar32 + 0x36) <= sVar63)) goto LAB_1400766e3;
        pbVar44 = (byte *)(*(longlong *)(lVar32 + 8) + (longlong)sVar63 * 0x18 + 0xc);
      }
      bVar57 = *pbVar44;
      if ((char)bVar57 < 'B') {
        return uVar33;
      }
LAB_1400766e3:
      FUN_140073cc0(plVar18,0x5e,(int)uVar33,1,0,
                    (longlong *)(&DAT_1401044f0 + ((uint)bVar57 * 2 - 0x84)),0xffffffff);
      return uVar33 & 0xffffffff;
    }
    iVar28 = *(int *)(param_2 + 0x2c);
    if (iVar28 < 0) {
      uVar59 = (uint)param_1[8];
      if ((int)uVar59 < 0) {
        lVar32 = (longlong)*(short *)(param_2 + 0x30);
        if (lVar32 < 0) {
          return (ulonglong)~uVar59;
        }
        lVar56 = *(longlong *)(param_2 + 0x40);
        lVar20 = *(longlong *)(lVar56 + 8);
        lVar34 = lVar20 + lVar32 * 0x18;
        local_88 = param_1;
        uVar36 = FUN_140077180(lVar56,(int)*(short *)(param_2 + 0x30));
        uVar59 = (int)(short)uVar36 - uVar59;
        uVar17 = *(ushort *)(lVar20 + 0x12 + lVar32 * 0x18);
        if ((uVar17 & 0x60) != 0) {
          if ((uVar17 & 0x100) != 0) {
            FUN_1400117e0((longlong *)local_88);
            return 0;
          }
          uVar48 = uVar17 | 0x100;
          *(ushort *)(lVar34 + 0x12) = uVar48;
          if ((char)uVar17 < '\0') {
            FUN_140077480((longlong *)local_88,lVar56,lVar34,uVar59);
            uVar48 = *(ushort *)(lVar34 + 0x12);
          }
          *(ushort *)(lVar34 + 0x12) = uVar48 & 0xfe7f;
          return (ulonglong)uVar59;
        }
        if (*(char *)(lVar34 + 0xc) != 'E') {
          return (ulonglong)uVar59;
        }
        FUN_1400534d0((longlong)plVar18,0x4f,uVar59,uVar31);
        goto LAB_14007560f;
      }
      iVar28 = uVar59 - 1;
    }
    FUN_140077740((longlong)param_1,*(longlong *)(param_2 + 0x40),(int)*(short *)(param_2 + 0x30),
                  iVar28,uVar31,param_2[2]);
    if (*(longlong *)(param_2 + 0x40) != 0) {
      return uVar33;
    }
    bVar57 = param_2[1];
    goto joined_r0x0001400755aa;
  case 0xa7:
    lVar32 = *(longlong *)(param_2 + 0x38);
    if (((lVar32 != 0) && (iVar28 = (int)*(short *)(param_2 + 0x32), -1 < iVar28)) &&
       (iVar28 < *(int *)(lVar32 + 0x38))) {
      return (ulonglong)
             *(uint *)(*(longlong *)(lVar32 + 0x30) + 0x10 + (ulonglong)(uint)(iVar28 << 5));
    }
    FUN_1400117e0((longlong *)param_1);
    break;
  case 0xa8:
    pcVar46 = *(char **)(param_2 + 0x38);
    plVar39 = (longlong *)
              ((longlong)*(short *)(param_2 + 0x32) * 0x20 + *(longlong *)(pcVar46 + 0x20));
    if (*pcVar46 == '\0') {
      return (ulonglong)*(uint *)((longlong)plVar39 + 0x14);
    }
    if (pcVar46[1] == '\0') goto switchD_140074ab5_caseD_a6;
    lVar32 = *plVar39;
    FUN_140053550((longlong)plVar18,0x5c,*(undefined4 *)(pcVar46 + 8),
                  (int)*(short *)((longlong)plVar39 + 0x1a),uVar31);
    if ((longlong)(short)plVar39[3] < 0) {
      return uVar33;
    }
    bVar57 = *(byte *)(*(longlong *)(lVar32 + 8) + 0xc + (longlong)(short)plVar39[3] * 0x18);
joined_r0x0001400755aa:
    if (bVar57 != 0x45) {
      return uVar33;
    }
LAB_14007560f:
    FUN_140073be0((longlong)plVar18,0x55,uVar31);
    return uVar33;
  case 0xa9:
    goto switchD_140074ab5_caseD_a9;
  case 0xab:
    if ((param_2[7] & 1) != 0) {
      return (ulonglong)*(uint *)(*(longlong *)(param_2 + 0x40) + 0x60);
    }
    pbVar44 = (byte *)*param_1;
    bVar57 = *(byte *)((longlong)pbVar44 + 0x60);
    local_88 = param_1;
    if (*(char *)((longlong)param_1 + 0x23) != '\0') {
      local_128._4_2_ = 2;
      auVar21 = local_128;
      local_148._8_8_ = FUN_14007bef0;
      local_138._0_8_ = FUN_14007c060;
      local_128._12_4_ = auVar22._12_4_;
      local_128._0_8_ = auVar21._0_8_;
      local_128._8_4_ = 0;
      FUN_14007c080((longlong)local_148,(longlong)param_2);
      if (local_128._4_2_ != 0) {
        uVar33 = FUN_140077ee0((longlong *)local_88,param_2,0xffffffff);
        return uVar33;
      }
    }
    puVar61 = *(uint **)(param_2 + 0x20);
    if (puVar61 == (uint *)0x0) {
      uVar59 = 0;
    }
    else {
      uVar59 = *puVar61;
    }
    local_b0 = param_2;
    local_7c = uVar31;
    pauVar38 = FUN_140018730((longlong)pbVar44,*(byte **)(param_2 + 8),uVar59,(uint)bVar57,'\0');
    param_1 = local_88;
    if ((pauVar38 == (undefined1 (*) [16])0x0) || (*(longlong *)pauVar38[2] != 0)) {
      FUN_1400117e0((longlong *)local_88);
      uVar33 = (ulonglong)local_7c;
      break;
    }
    if ((*(uint *)(*pauVar38 + 4) & 0x400000) != 0) {
      uVar33 = FUN_1400781c0((longlong *)local_88,puVar61,(ulonglong)*(uint *)(*pauVar38 + 8),
                             (ulonglong)local_7c);
      return uVar33;
    }
    if ((*(uint *)(*pauVar38 + 4) & 0x280000) != 0) {
      FUN_1400786e0((longlong *)local_88,(longlong)local_b0,(longlong)pauVar38);
    }
    if ((int)uVar59 < 1) {
      iVar51 = 0;
      iVar28 = 0;
      if (puVar61 != (uint *)0x0) {
        plVar39 = (longlong *)0x0;
        goto LAB_140077003;
      }
      iVar30 = 0;
      iVar23 = 0;
      if (((*pauVar38)[4] & 0x20) != 0) goto LAB_1400770c4;
    }
    else {
      puVar53 = puVar61 + 2;
      local_a0 = (char *)CONCAT44(local_a0._4_4_,uVar59);
      uVar33 = 0;
      uVar36 = 0;
      plVar39 = (longlong *)0x0;
      local_b8 = puVar61;
      local_98 = pbVar44;
      do {
        if ((uVar36 < 0x20) &&
           (uVar25 = FUN_1400691a0(*(longlong *)puVar53), (int)CONCAT62(extraout_var,uVar25) != 0))
        {
          uVar33 = (ulonglong)((uint)uVar33 | 1 << ((uint)uVar36 & 0x1f));
        }
        if ((((*pauVar38)[4] & 0x20) != 0) && (plVar39 == (longlong *)0x0)) {
          plVar39 = FUN_140055ee0(local_88,*(byte **)puVar53);
        }
        uVar36 = uVar36 + 1;
        puVar53 = puVar53 + 8;
      } while (uVar59 != uVar36);
      pbVar44 = local_98;
      puVar61 = local_b8;
      uVar59 = (uint)local_a0;
      local_a8 = uVar33;
      if (local_b8 == (uint *)0x0) {
        iVar28 = 0;
      }
      else {
        if ((int)uVar33 == 0) {
LAB_140077003:
          iVar28 = FUN_140078720((longlong)local_88,uVar59);
          local_a8 = 0;
        }
        else {
          iVar28 = (int)local_88[7] + 1;
          *(uint *)(local_88 + 7) = (int)local_88[7] + (uint)local_a0;
        }
        uVar31 = *(uint *)(*pauVar38 + 4) & 0xc0;
        if (uVar31 != 0) {
          cVar24 = **(char **)(puVar61 + 2);
          if ((cVar24 == -0x58) || (cVar24 == -0x5a)) {
            (*(char **)(puVar61 + 2))[2] = (char)uVar31;
          }
        }
        FUN_140078780(local_88,(ushort *)puVar61,iVar28,0,3);
      }
      if ((int)uVar59 < 2) {
        uVar33 = 8;
        if (uVar59 == 1) goto LAB_140077086;
      }
      else {
        uVar33 = (ulonglong)(local_b0[4] >> 7) << 5 | 8;
LAB_140077086:
        pauVar38 = FUN_140078a50((longlong)pbVar44,pauVar38,uVar59,
                                 *(char **)((longlong)puVar61 + uVar33));
      }
      iVar51 = (int)local_a8;
      iVar30 = iVar28;
      if (((*pauVar38)[4] & 0x20) != 0) {
        iVar23 = iVar51;
        if (plVar39 == (longlong *)0x0) {
LAB_1400770c4:
          iVar51 = iVar23;
          plVar39 = *(longlong **)((longlong)pbVar44 + 0x10);
          iVar30 = iVar28;
        }
        FUN_140073cc0(plVar18,0x53,0,0,0,plVar39,0xfffffffe);
      }
    }
    uVar31 = local_7c;
    puVar42 = local_88;
    FUN_140078bf0((longlong *)local_88,iVar51,iVar30,local_7c,uVar59,(undefined8 *)pauVar38,
                  (uint)local_b0[2]);
    if ((uVar59 != 0) && (iVar51 == 0)) {
      if (uVar59 == 1) {
        if (iVar30 != 0) {
          bVar57 = *(byte *)((longlong)puVar42 + 0x1f);
          if ((ulonglong)bVar57 < 8) {
            *(byte *)((longlong)local_88 + 0x1f) = bVar57 + 1;
            *(int *)((longlong)local_88 + (ulonglong)bVar57 * 4 + 200) = iVar30;
            return (ulonglong)uVar31;
          }
        }
      }
      else if ((int)puVar42[5] < (int)uVar59) {
        *(uint *)(puVar42 + 5) = uVar59;
        *(int *)((longlong)puVar42 + 0x2c) = iVar30;
      }
    }
    return (ulonglong)uVar31;
  case 0xac:
    pbVar44 = *(byte **)(param_2 + 0x10);
    if (*pbVar44 == 0x98) {
      FUN_140077a10(plVar18,*(byte **)(pbVar44 + 8),1,uVar31);
      return uVar33;
    }
    if (*pbVar44 == 0x9a) {
      iVar28 = 1;
      param_2 = pbVar44;
LAB_14007562a:
      FUN_1400777c0((longlong *)param_1,(longlong)param_2,iVar28,uVar31);
      return uVar33;
    }
    local_148[0] = 0x9a;
    auVar22 = local_148;
    local_148._12_4_ = auVar21._12_4_;
    local_148._0_4_ = auVar22._0_4_;
    local_148._4_8_ = 0x4400;
    uVar27 = FUN_140077c70((longlong *)param_1,local_148,&local_8c);
    uVar29 = FUN_140077c70((longlong *)param_1,*(byte **)(param_2 + 0x10),&local_bc);
    FUN_140053550((longlong)plVar18,0x6b,uVar29,uVar27,uVar31);
    break;
  case 0xae:
    uVar27 = FUN_140077c70((longlong *)param_1,*(byte **)(param_2 + 0x10),&local_8c);
    lVar32 = *(longlong *)(param_2 + 0x18);
    bVar57 = *(byte *)(lVar32 + 5);
    while ((bVar57 & 0x10) != 0) {
      lVar32 = *(longlong *)(lVar32 + 0x10);
      bVar57 = *(byte *)(lVar32 + 5);
    }
    bVar62 = *(char *)(*(longlong *)(lVar32 + 8) + 4) == '\0';
    bVar57 = param_2[2];
    iVar28 = (int)plVar18[0x13];
    uVar59 = (uint)!bVar62;
    if (iVar28 < *(int *)((longlong)plVar18 + 0x9c)) {
      lVar34 = (longlong)iVar28;
      *(int *)(plVar18 + 0x13) = iVar28 + 1;
      lVar32 = plVar18[0x12];
      *(undefined4 *)(lVar32 + lVar34 * 0x18) = 0x59;
      *(undefined4 *)(lVar32 + 4 + lVar34 * 0x18) = uVar27;
      *(uint *)(lVar32 + 8 + lVar34 * 0x18) = uVar31;
      *(uint *)(lVar32 + 0xc + lVar34 * 0x18) = uVar59;
      *(undefined8 *)(lVar32 + 0x10 + lVar34 * 0x18) = 0;
    }
    else {
      iVar28 = FUN_1400535b0((longlong)plVar18,0x59,uVar27,uVar31,uVar59);
    }
    if (*(char *)(*plVar18 + 99) == '\0') {
      lVar32 = plVar18[0x12];
      *(undefined1 *)(lVar32 + 1 + (longlong)iVar28 * 0x18) = 0xfd;
      *(uint *)(lVar32 + 0x10 + (longlong)iVar28 * 0x18) = (uint)(bVar62 != (bVar57 == 0x2d));
    }
    break;
  case 0xaf:
    return (ulonglong)*(uint *)(param_2 + 0x2c);
  case 0xb0:
    goto switchD_140074ab5_caseD_b0;
  case 0xb1:
    pcVar46 = *(char **)(param_2 + 0x10);
    if (*(int *)(pcVar46 + 0x2c) == 0) {
      iVar28 = FUN_140078d80((longlong *)param_1,pcVar46);
      pcVar46 = *(char **)(param_2 + 0x10);
      *(int *)(pcVar46 + 0x2c) = iVar28;
    }
    cVar24 = *pcVar46;
    if (cVar24 == -0x51) {
      cVar24 = pcVar46[2];
    }
    pcVar43 = pcVar46;
    if (cVar24 != -0x50) {
      iVar28 = 1;
      if (cVar24 != -0x77) goto LAB_14007578d;
      pcVar43 = *(char **)(pcVar46 + 0x20);
    }
    iVar28 = **(int **)(pcVar43 + 0x20);
LAB_14007578d:
    if (*(int *)(param_2 + 0x2c) != iVar28) {
      FUN_1400117e0((longlong *)param_1);
      pcVar46 = *(char **)(param_2 + 0x10);
    }
    return (ulonglong)(uint)((int)*(short *)(param_2 + 0x30) + *(int *)(pcVar46 + 0x2c));
  case 0xb2:
    uVar47 = *(undefined1 *)((longlong)param_1 + 0x23);
    uVar27 = *(undefined4 *)(param_2 + 0x2c);
    iVar28 = (int)plVar18[0x13];
    if (iVar28 < *(int *)((longlong)plVar18 + 0x9c)) {
      lVar34 = (longlong)iVar28;
      *(int *)(plVar18 + 0x13) = iVar28 + 1;
      lVar32 = plVar18[0x12];
      *(undefined4 *)(lVar32 + lVar34 * 0x18) = 0x16;
      *(undefined4 *)(lVar32 + 4 + lVar34 * 0x18) = uVar27;
      puVar1 = (undefined8 *)(lVar32 + 8 + lVar34 * 0x18);
      *puVar1 = 0;
      puVar1[1] = 0;
    }
    else {
      iVar28 = FUN_1400535b0((longlong)plVar18,0x16,uVar27,0,0);
    }
    *(undefined1 *)((longlong)param_1 + 0x23) = 0;
    uVar36 = FUN_140074a40(param_1,*(byte **)(param_2 + 0x10),uVar33);
    uVar33 = uVar36 & 0xffffffff;
    *(undefined1 *)((longlong)param_1 + 0x23) = uVar47;
    iVar51 = (int)plVar18[0x13];
    if (*(char *)(*plVar18 + 99) == '\0') {
      iVar30 = iVar51 + -1;
      if (-1 < iVar28) {
        iVar30 = iVar28;
      }
      lVar32 = plVar18[0x12];
      *(int *)(lVar32 + 8 + (longlong)iVar30 * 0x18) = iVar51;
      *(int *)(lVar32 + (longlong)iVar30 * 0x18 + 0xc) = (int)uVar36;
    }
    else {
      DAT_14011eb70 = iVar51;
      DAT_14011eb74 = (int)uVar36;
    }
  }
LAB_140075984:
  if (local_8c != 0) {
    bVar57 = *(byte *)((longlong)param_1 + 0x1f);
    if ((ulonglong)bVar57 < 8) {
      *(byte *)((longlong)param_1 + 0x1f) = bVar57 + 1;
      *(int *)((longlong)param_1 + (ulonglong)bVar57 * 4 + 200) = local_8c;
    }
  }
  if (local_bc != 0) {
    bVar57 = *(byte *)((longlong)param_1 + 0x1f);
    if ((ulonglong)bVar57 < 8) {
      *(byte *)((longlong)param_1 + 0x1f) = bVar57 + 1;
      *(int *)((longlong)param_1 + (ulonglong)bVar57 * 4 + 200) = local_bc;
    }
  }
                    /* WARNING: Read-only address (ram,0x0001400fb7d0) is written */
                    /* WARNING: Read-only address (ram,0x0001400fb7e0) is written */
                    /* WARNING: Read-only address (ram,0x0001400fb7d0) is written */
                    /* WARNING: Read-only address (ram,0x0001400fb7e0) is written */
  return uVar33;
switchD_140074ab5_caseD_70:
  param_2 = *(byte **)(param_2 + 0x10);
  goto joined_r0x000140074a8f;
LAB_140075fe2:
  auVar21._12_4_ = 0;
  auVar21._0_12_ = local_148._4_12_;
  local_148 = auVar21 << 0x20;
  local_e0 = 0;
  iVar51 = (int)pcVar46;
  if (iVar51 != 0) {
    puVar45 = &DAT_14011eb68;
    if (*(char *)(*plVar18 + 99) == '\0') {
      iVar30 = (int)plVar18[0x13] + -1;
      if (-1 < iVar51) {
        iVar30 = iVar51;
      }
      puVar45 = (undefined1 *)((longlong)iVar30 * 0x18 + plVar18[0x12]);
    }
    *(int *)(puVar45 + 8) = (int)plVar18[0x13];
  }
  bVar57 = *pbVar44;
  if (bVar57 == 0x89) {
    pbVar52 = *(byte **)(*(longlong *)(*(longlong *)(pbVar44 + 0x20) + 0x20) + uVar33);
    iVar51 = (int)local_100 + (int)local_b0;
LAB_1400760b9:
    local_a8 = CONCAT44(local_a8._4_4_,iVar51);
  }
  else {
    if (bVar57 == 0xb0) {
      pbVar52 = *(byte **)(*(longlong *)(pbVar44 + 0x20) + uVar33);
      iVar51 = FUN_140077c70((longlong *)param_1,pbVar52,(int *)local_148);
      goto LAB_1400760b9;
    }
    if (bVar57 == 0xaf) {
      pbVar52 = pbVar44;
      if (pbVar44[2] == 0xb0) {
        piVar37 = *(int **)(pbVar44 + 0x20);
LAB_1400760a7:
        if (1 < *piVar37) {
          pbVar52 = *(byte **)((longlong)piVar37 + uVar33);
        }
      }
      else if (pbVar44[2] == 0x89) {
        piVar37 = *(int **)(*(longlong *)(pbVar44 + 0x20) + 0x20);
        goto LAB_1400760a7;
      }
      iVar51 = *(int *)(pbVar44 + 0x2c) + (int)local_b0;
      goto LAB_1400760b9;
    }
    pbVar52 = (byte *)0x0;
    local_a8 = local_a8 & 0xffffffff00000000;
  }
  bVar57 = *local_e8;
  local_98 = (byte *)uVar33;
  if (bVar57 == 0x89) {
    pbVar44 = *(byte **)(*(longlong *)(*(longlong *)(local_e8 + 0x20) + 0x20) + uVar33);
    iVar51 = (uint)local_b0 + (int)local_f8;
  }
  else if (bVar57 == 0xb0) {
    pbVar44 = *(byte **)(*(longlong *)(local_e8 + 0x20) + uVar33);
    iVar51 = FUN_140077c70((longlong *)param_1,pbVar44,&local_e0);
  }
  else if (bVar57 == 0xaf) {
    pbVar44 = local_e8;
    if (local_e8[2] == 0xb0) {
      piVar37 = *(int **)(local_e8 + 0x20);
LAB_14007614f:
      if (1 < *piVar37) {
        pbVar44 = *(byte **)((longlong)piVar37 + uVar33);
      }
    }
    else if (local_e8[2] == 0x89) {
      piVar37 = *(int **)(*(longlong *)(local_e8 + 0x20) + 0x20);
      goto LAB_14007614f;
    }
    iVar51 = *(int *)(local_e8 + 0x2c) + (uint)local_b0;
  }
  else {
    pbVar44 = (byte *)0x0;
    iVar51 = 0;
  }
  local_a0 = (char *)(ulonglong)*(uint *)(plVar18 + 0x13);
  uVar31 = (uint)(byte)local_88;
  FUN_140077d90(param_1,pbVar52,pbVar44,(ulonglong)uVar31,(int)local_a8,iVar51,(uint)local_b8,
                (byte)local_c8,local_cc);
  pbVar44 = local_b0;
  if (local_148._0_4_ != 0) {
    bVar57 = *(byte *)((longlong)param_1 + 0x1f);
    if ((ulonglong)bVar57 < 8) {
      *(byte *)((longlong)param_1 + 0x1f) = bVar57 + 1;
      *(undefined4 *)((longlong)param_1 + (ulonglong)bVar57 * 4 + 200) = local_148._0_4_;
    }
  }
  if (local_e0 != 0) {
    bVar57 = *(byte *)((longlong)param_1 + 0x1f);
    if ((ulonglong)bVar57 < 8) {
      *(byte *)((longlong)param_1 + 0x1f) = bVar57 + 1;
      *(int *)((longlong)param_1 + (ulonglong)bVar57 * 4 + 200) = local_e0;
    }
  }
  if ((((byte)local_88 == '8') || (uVar31 == 0x36)) &&
     ((longlong)local_b0 < (longlong)(int)(iVar28 - 1U))) {
    uVar26 = *(uint *)(plVar18 + 0x13);
    if ((int)uVar26 < *(int *)((longlong)plVar18 + 0x9c)) {
      lVar34 = (longlong)(int)uVar26;
      *(uint *)(plVar18 + 0x13) = uVar26 + 1;
      lVar32 = plVar18[0x12];
      *(undefined1 *)(lVar32 + lVar34 * 0x18) = 0x3a;
      *(undefined1 (*) [16])(lVar32 + 1 + lVar34 * 0x18) = (undefined1  [16])0x0;
      *(undefined8 *)(lVar32 + 0x10 + lVar34 * 0x18) = 0;
      local_a0 = (char *)(ulonglong)uVar26;
    }
    else {
      iVar30 = FUN_1400535b0((longlong)plVar18,0x3a,0,0,0);
      local_a0 = (char *)CONCAT44(extraout_var_01,iVar30);
    }
  }
  uVar26 = local_7c;
  iVar30 = (int)plVar18[0x13];
  lVar32 = (longlong)iVar30;
  if ((char)local_dc == '\0') {
    if (*(int *)((longlong)plVar18 + 0x9c) <= iVar30) {
      iVar51 = 0;
      uVar47 = 0x46;
      uVar27 = 0;
      goto LAB_14007632a;
    }
    *(int *)(plVar18 + 0x13) = iVar30 + 1;
    lVar34 = plVar18[0x12];
    *(undefined8 *)(lVar34 + lVar32 * 0x18) = 0x46;
    *(uint *)(lVar34 + 8 + lVar32 * 0x18) = local_7c;
    *(undefined4 *)(lVar34 + 0xc + lVar32 * 0x18) = 0;
LAB_1400762f6:
    *(undefined8 *)(lVar34 + 0x10 + lVar32 * 0x18) = 0;
  }
  else {
    if (iVar30 < *(int *)((longlong)plVar18 + 0x9c)) {
      *(int *)(plVar18 + 0x13) = iVar30 + 1;
      lVar34 = plVar18[0x12];
      *(undefined4 *)(lVar34 + lVar32 * 0x18) = 0x5a;
      *(int *)(lVar34 + 4 + lVar32 * 0x18) = (int)local_a8;
      *(uint *)(lVar34 + 8 + lVar32 * 0x18) = local_7c;
      *(int *)(lVar34 + 0xc + lVar32 * 0x18) = iVar51;
      goto LAB_1400762f6;
    }
    uVar47 = 0x5a;
    uVar27 = (int)local_a8;
LAB_14007632a:
    FUN_1400535b0((longlong)plVar18,uVar47,uVar27,local_7c,iVar51);
  }
  pbVar52 = local_98;
  uVar33 = (ulonglong)uVar26;
  if ((byte *)(ulonglong)(iVar28 - 1U) == pbVar44) goto LAB_1400763ea;
  iVar51 = (int)plVar18[0x13];
  lVar32 = (longlong)iVar51;
  if ((byte)local_88 == '5') {
    if (iVar51 < *(int *)((longlong)plVar18 + 0x9c)) {
      *(int *)(plVar18 + 0x13) = iVar51 + 1;
      lVar34 = plVar18[0x12];
      uVar33 = lVar32 * 3;
      *(undefined4 *)(lVar34 + lVar32 * 0x18) = 0x33;
      *(uint *)(lVar34 + 4 + lVar32 * 0x18) = uVar26;
      *(uint *)(lVar34 + 8 + lVar32 * 0x18) = (uint)local_b8;
      *(undefined4 *)(lVar34 + 0xc + lVar32 * 0x18) = 0;
      *(undefined8 *)(lVar34 + 0x10 + lVar32 * 0x18) = 0;
    }
    else {
      uVar31 = FUN_1400535b0((longlong)plVar18,0x33,uVar26,(uint)local_b8,0);
      uVar33 = (ulonglong)uVar31;
    }
    local_88 = (ulonglong *)CONCAT44(local_88._4_4_,(int)CONCAT71((int7)(uVar33 >> 8),0x35));
  }
  else {
    if (iVar51 < *(int *)((longlong)plVar18 + 0x9c)) {
      *(int *)(plVar18 + 0x13) = iVar51 + 1;
      lVar34 = plVar18[0x12];
      *(undefined8 *)(lVar34 + lVar32 * 0x18) = 0xb;
      *(uint *)(lVar34 + 8 + lVar32 * 0x18) = (uint)local_b8;
      *(undefined4 *)(lVar34 + 0xc + lVar32 * 0x18) = 0;
      *(undefined8 *)(lVar34 + 0x10 + lVar32 * 0x18) = 0;
    }
    else {
      FUN_1400535b0((longlong)plVar18,0xb,0,(uint)local_b8,0);
    }
    if ((byte *)(ulonglong)(iVar28 - 2) == pbVar44) {
      uVar31 = local_ec;
    }
    local_88 = (ulonglong *)CONCAT44(local_88._4_4_,uVar31);
  }
  local_b0 = (byte *)((longlong)pbVar44 + 1);
  uVar33 = (longlong)pbVar52 + 0x20;
  pcVar46 = local_a0;
  pbVar44 = local_d8;
  goto LAB_140075fe2;
LAB_1400763ea:
  if (*(char *)(*plVar18 + 99) == '\0') {
    iVar28 = (int)plVar18[0x13] + -1;
    if (-1 < (int)local_a0) {
      iVar28 = (int)local_a0;
    }
    puVar45 = (undefined1 *)((longlong)iVar28 * 0x18 + plVar18[0x12]);
  }
  else {
    puVar45 = &DAT_14011eb68;
  }
  *(int *)(puVar45 + 8) = (int)plVar18[0x13];
  FUN_14007a1f0((longlong)plVar18,(uint)local_b8);
  if (uVar59 == 0x34) {
    FUN_1400534d0((longlong)plVar18,0x13,uVar26,uVar26);
  }
  goto LAB_140075984;
LAB_140075354:
  do {
    pbVar44 = pbVar44 + 1;
    uVar26 = uVar59 << 8;
    uVar59 = (byte)(&DAT_1400fd2b0)[bVar57] | uVar26;
    bVar41 = 0x42;
    if ((int)uVar59 < 0x636c6f62) {
      if (uVar59 == 0x626c6f62) {
        bVar41 = 0x41;
        if ((bVar40 != 0x43) && (bVar40 != 0x45)) goto LAB_1400753a8;
      }
      else if (uVar59 != 0x63686172) {
LAB_1400753a8:
        bVar41 = 0x45;
        if ((uVar59 != 0x646f7562 && (uVar59 != 0x666c6f61 && uVar59 != 0x7265616c) ||
             bVar40 != 0x43) &&
           (bVar41 = bVar40, ((uint)(byte)(&DAT_1400fd2b0)[bVar57] | uVar26 & 0xffffff) == 0x696e74)
           ) {
          bVar40 = 0x44;
          break;
        }
      }
    }
    else if ((uVar59 != 0x636c6f62) && (uVar59 != 0x74657874)) goto LAB_1400753a8;
    bVar40 = bVar41;
    bVar57 = *pbVar44;
  } while (bVar57 != 0);
  uVar59 = (uint)bVar40;
LAB_140075d9d:
  iVar28 = (int)plVar18[0x13];
  lVar32 = (longlong)iVar28;
  if (*(int *)((longlong)plVar18 + 0x9c) <= iVar28) {
    FUN_1400535b0((longlong)plVar18,0x56,uVar31,uVar59,0);
    return uVar33;
  }
  *(int *)(plVar18 + 0x13) = iVar28 + 1;
  lVar34 = plVar18[0x12];
  *(undefined4 *)(lVar34 + lVar32 * 0x18) = 0x56;
  *(uint *)(lVar34 + 4 + lVar32 * 0x18) = uVar31;
  *(uint *)(lVar34 + 8 + lVar32 * 0x18) = uVar59;
  goto LAB_140074af0;
switchD_140074ab5_caseD_15:
  iVar28 = (int)plVar18[0x13];
  lVar32 = (longlong)iVar28;
  if (*(int *)((longlong)plVar18 + 0x9c) <= iVar28) {
    uVar47 = 0x49;
    uVar59 = 0;
LAB_140074b19:
    FUN_1400535b0((longlong)plVar18,uVar47,uVar59,uVar31,0);
    return uVar33;
  }
  *(int *)(plVar18 + 0x13) = iVar28 + 1;
  lVar34 = plVar18[0x12];
  *(undefined8 *)(lVar34 + lVar32 * 0x18) = 0x49;
  goto LAB_140074aeb;
  while (iVar28 = iVar28 + puVar19[(longlong)iVar28 + 1], iVar28 < (int)puVar19[1]) {
LAB_140075c71:
    if (puVar19[iVar28] == (int)*(short *)(param_2 + 0x30)) {
      plVar39 = (longlong *)(puVar19 + (longlong)iVar28 + 2);
      goto LAB_14007676d;
    }
  }
LAB_140075c8b:
  plVar39 = (longlong *)0x0;
LAB_14007676d:
  *puVar19 = 0;
  FUN_140074990(plVar18,plVar39,0xffffffff);
  return uVar33;
switchD_140074ab5_caseD_a9:
  for (; (param_2[5] & 0x10) != 0; param_2 = *(byte **)(param_2 + 0x10)) {
  }
  uVar59 = (uint)(*(char *)(*(longlong *)(param_2 + 8) + 4) == '\0');
  iVar28 = (int)plVar18[0x13];
  lVar32 = (longlong)iVar28;
  if (*(int *)((longlong)plVar18 + 0x9c) <= iVar28) {
    uVar47 = 0x46;
    goto LAB_140074b19;
  }
  *(int *)(plVar18 + 0x13) = iVar28 + 1;
  lVar34 = plVar18[0x12];
  *(undefined4 *)(lVar34 + lVar32 * 0x18) = 0x46;
  *(uint *)(lVar34 + 4 + lVar32 * 0x18) = uVar59;
LAB_140074aeb:
  *(uint *)(lVar34 + 8 + lVar32 * 0x18) = uVar31;
LAB_140074af0:
  *(undefined4 *)(lVar34 + 0xc + lVar32 * 0x18) = 0;
  *(undefined8 *)(lVar34 + 0x10 + lVar32 * 0x18) = 0;
  return uVar33;
}

