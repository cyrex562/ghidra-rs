
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

undefined8
FUN_14007b360(longlong param_1,byte *param_2,undefined8 param_3,undefined4 param_4,
             undefined8 *param_5)

{
  double dVar1;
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
  undefined1 auVar17 [16];
  undefined1 auVar18 [16];
  uint uVar19;
  byte *pbVar20;
  undefined8 uVar21;
  undefined8 *puVar22;
  undefined1 (*pauVar23) [16];
  undefined8 uVar24;
  ushort uVar25;
  ulonglong uVar26;
  ulonglong uVar27;
  undefined4 uVar28;
  undefined8 unaff_RSI;
  byte bVar29;
  char cVar30;
  ulonglong uVar31;
  ulonglong uVar32;
  uint uVar33;
  undefined8 in_R11;
  ulonglong uVar34;
  longlong lVar35;
  undefined1 auVar36 [16];
  undefined1 auVar37 [16];
  undefined1 (*local_88) [16];
  char local_79;
  
  cVar2 = (char)param_4;
  local_88 = (undefined1 (*) [16])0x0;
  for (; (bVar29 = *param_2, bVar29 == 0xad || (bVar29 == 0xb4));
      param_2 = *(byte **)(param_2 + 0x10)) {
  }
  if (bVar29 == 0xaf) {
    bVar29 = param_2[2];
  }
  cVar30 = (char)param_3;
  if (bVar29 == 0xac) {
    param_2 = *(byte **)(param_2 + 0x10);
    bVar29 = *param_2;
    if ((bVar29 | 2) != 0x9a) {
      uVar21 = FUN_14007b360(param_1,param_2,param_3,param_4,&local_88);
      pauVar23 = local_88;
      uVar24 = 0;
      if (local_88 != (undefined1 (*) [16])0x0 && (int)uVar21 == 0) {
        FUN_140045a90((double *)local_88);
        uVar25 = *(ushort *)(*pauVar23 + 8);
        if ((uVar25 & 8) == 0) {
          if (*(longlong *)*pauVar23 == -0x8000000000000000) {
            *(undefined8 *)*pauVar23 = 0x43e0000000000000;
            *(ushort *)(*pauVar23 + 8) = uVar25 & 0x3e40 | 8;
          }
          else {
            *(longlong *)*pauVar23 = -*(longlong *)*pauVar23;
          }
        }
        else {
          (*pauVar23)[7] = (*pauVar23)[7] ^ 0x80;
        }
        FUN_14003faa0((double *)pauVar23,cVar2,cVar30);
        uVar24 = 0;
      }
      goto switchD_14007b53b_caseD_75;
    }
    lVar35 = -1;
  }
  else {
    if (bVar29 == 0x24) {
      pbVar20 = *(byte **)(param_2 + 8);
      bVar29 = *pbVar20;
      if (bVar29 == 0) {
        uVar28 = (undefined4)CONCAT71((int7)((ulonglong)unaff_RSI >> 8),0x43);
      }
      else {
        uVar31 = CONCAT71((int7)((ulonglong)in_R11 >> 8),0x43);
        uVar19 = 0;
        do {
          pbVar20 = pbVar20 + 1;
          uVar33 = (uint)(byte)(&DAT_1400fd2b0)[bVar29] | uVar19 << 8;
          uVar26 = CONCAT71((uint7)(uint3)uVar19,0x42);
          if ((int)uVar33 < 0x636c6f62) {
            if (uVar33 == 0x626c6f62) {
              uVar26 = CONCAT71((uint7)(uint3)uVar19,0x41);
              if (((char)uVar31 != 'C') && (((uint)uVar31 & 0xff) != 0x45)) goto LAB_14007b486;
            }
            else if (uVar33 != 0x63686172) {
LAB_14007b486:
              uVar26 = CONCAT71((int7)(uVar26 >> 8),0x45);
              if ((uVar33 != 0x646f7562 && (uVar33 != 0x666c6f61 && uVar33 != 0x7265616c) ||
                   (char)uVar31 != 'C') &&
                 (uVar26 = uVar31 & 0xffffffff,
                 ((uint)(byte)(&DAT_1400fd2b0)[bVar29] | uVar19 << 8 & 0xffffff) == 0x696e74)) {
                uVar28 = (undefined4)CONCAT71((int7)(uVar26 >> 8),0x44);
                break;
              }
            }
          }
          else if ((uVar33 != 0x636c6f62) && (uVar33 != 0x74657874)) goto LAB_14007b486;
          bVar29 = *pbVar20;
          uVar28 = (undefined4)uVar26;
          uVar31 = uVar26;
          uVar19 = uVar33;
        } while (bVar29 != 0);
      }
      uVar21 = FUN_14007b360(param_1,*(byte **)(param_2 + 0x10),param_3,uVar28,param_5);
      if ((double *)*param_5 == (double *)0x0) {
        return uVar21;
      }
      FUN_14003fbe0((double *)*param_5,(byte)uVar28,'\x01');
      FUN_14003faa0((double *)*param_5,cVar2,'\x01');
      return uVar21;
    }
    lVar35 = 1;
  }
  uVar24 = 0;
  pauVar23 = (undefined1 (*) [16])0x0;
  switch(bVar29) {
  case 0x74:
  case 0x98:
  case 0x9a:
    local_79 = cVar30;
    if (param_1 == 0) {
      pauVar23 = (undefined1 (*) [16])FUN_140002c10(0x38);
    }
    else {
      pauVar23 = (undefined1 (*) [16])FUN_14001cfd0(param_1,0x38);
    }
    if (pauVar23 == (undefined1 (*) [16])0x0) goto LAB_14007b83d;
    *(undefined8 *)*pauVar23 = 0;
    *(undefined8 *)(*pauVar23 + 8) = 0;
    *(undefined8 *)pauVar23[2] = 0;
    *(undefined8 *)(pauVar23[2] + 8) = 0;
    *(undefined8 *)pauVar23[1] = 0;
    *(undefined8 *)(pauVar23[1] + 8) = 0;
    *(undefined8 *)pauVar23[3] = 0;
    *(undefined2 *)(*pauVar23 + 8) = 1;
    *(longlong *)(pauVar23[2] + 8) = param_1;
    if ((param_2[5] & 4) != 0) {
      *(longlong *)*pauVar23 = lVar35 * *(int *)(param_2 + 8);
      *(undefined2 *)(*pauVar23 + 8) = 4;
LAB_14007b718:
      if ((cVar2 == 'A') && ((bVar29 & 0xfd) == 0x98)) {
        uVar25 = *(ushort *)(*pauVar23 + 8);
        if ((uVar25 & 4) == 0) {
          if ((uVar25 & 8) == 0) {
            if ((uVar25 & 2) != 0) {
              FUN_140010300((double *)pauVar23,1);
            }
          }
          else {
            dVar1 = *(double *)*pauVar23;
            lVar35 = FUN_140034140(dVar1);
            if (((dVar1 == (double)lVar35) && (!NAN(dVar1) && !NAN((double)lVar35))) &&
               (lVar35 + 0x7fffffffffffffffU < 0xfffffffffffffffe)) {
              *(longlong *)*pauVar23 = lVar35;
              *(ushort *)(*pauVar23 + 8) = uVar25 & 0x3e40 | 4;
            }
          }
        }
      }
      else {
        FUN_14003faa0((double *)pauVar23,cVar2,'\x01');
      }
      uVar25 = *(ushort *)(*pauVar23 + 8);
      if ((uVar25 & 0x2c) != 0) {
        uVar25 = uVar25 & 0xfffd;
        *(ushort *)(*pauVar23 + 8) = uVar25;
      }
      uVar24 = 0;
      if (((local_79 != '\x01') && ((uVar25 & 2) != 0)) && (local_79 != (*pauVar23)[10])) {
        uVar24 = FUN_140033500((longlong *)pauVar23,local_79);
      }
      break;
    }
    puVar22 = (undefined8 *)FUN_140011980();
    if (puVar22 != (undefined8 *)0x0) {
      FUN_14000d980((longlong *)pauVar23,puVar22,-1,'\x01',FUN_14000e210);
      goto LAB_14007b718;
    }
    goto LAB_14007b83f;
  case 0x78:
    if (param_1 == 0) {
      pauVar23 = (undefined1 (*) [16])FUN_140002c10(0x38);
    }
    else {
      pauVar23 = (undefined1 (*) [16])FUN_14001cfd0(param_1,0x38);
    }
    uVar24 = 0;
    if (pauVar23 != (undefined1 (*) [16])0x0) {
      pauVar23[2] = (undefined1  [16])0x0;
      *pauVar23 = (undefined1  [16])0x0;
      pauVar23[1] = (undefined1  [16])0x0;
      *(undefined8 *)pauVar23[3] = 0;
      *(longlong *)(pauVar23[2] + 8) = param_1;
      *(undefined2 *)(*pauVar23 + 8) = 1;
      break;
    }
LAB_14007b83d:
    pauVar23 = (undefined1 (*) [16])0x0;
LAB_14007b83f:
    cVar2 = *(char *)(param_1 + 99);
joined_r0x00014007b9e5:
                    /* WARNING: Read-only address (ram,0x0001400fbd60) is written */
                    /* WARNING: Read-only address (ram,0x0001400fbd70) is written */
    if ((cVar2 == '\0') && (*(char *)(param_1 + 100) == '\0')) {
      *(undefined1 *)(param_1 + 99) = 1;
      if (0 < *(int *)(param_1 + 0xe4)) {
        *(undefined4 *)(param_1 + 0x198) = 1;
      }
      *(int *)(param_1 + 0x1a0) = *(int *)(param_1 + 0x1a0) + 1;
      *(undefined2 *)(param_1 + 0x1a4) = 0;
      if (*(longlong *)(param_1 + 0x160) != 0) {
        *(undefined4 *)(*(longlong *)(param_1 + 0x160) + 0x18) = 7;
      }
    }
    FUN_14000d600((longlong *)pauVar23);
    return 7;
  case 0x99:
    if (param_1 == 0) {
      pauVar23 = (undefined1 (*) [16])FUN_140002c10(0x38);
    }
    else {
      pauVar23 = (undefined1 (*) [16])FUN_14001cfd0(param_1,0x38);
    }
    if (pauVar23 == (undefined1 (*) [16])0x0) {
      pauVar23 = (undefined1 (*) [16])0x0;
      cVar2 = *(char *)(param_1 + 99);
      goto joined_r0x00014007b9e5;
    }
    *pauVar23 = (undefined1  [16])0x0;
    pauVar23[2] = (undefined1  [16])0x0;
    pauVar23[1] = (undefined1  [16])0x0;
    *(undefined8 *)pauVar23[3] = 0;
    *(undefined2 *)(*pauVar23 + 8) = 1;
    *(longlong *)(pauVar23[2] + 8) = param_1;
    lVar35 = *(longlong *)(param_2 + 8);
    uVar19 = FUN_1400d1d60(lVar35 + 2U);
    uVar19 = uVar19 & 0x3fffffff;
    uVar33 = (int)((uVar19 - ((int)(uVar19 - 1) >> 0x1f)) + -1) >> 1;
    puVar22 = FUN_14001cfd0(param_1,(ulonglong)(uVar33 + 1));
    auVar18 = _DAT_1400fbd70;
    auVar17 = _DAT_1400fbd60;
    if (puVar22 != (undefined8 *)0x0) {
      if (uVar19 < 3) {
        uVar31 = 0;
      }
      else {
        uVar26 = (ulonglong)(uVar19 - 2);
        uVar31 = 2;
        if (2 < uVar26) {
          uVar31 = uVar26;
        }
        if ((uVar19 - 2 < 0x1f) ||
           ((puVar22 < (undefined8 *)((uVar26 - 1 & 0xfffffffffffffffe) + lVar35 + 4) &&
            (lVar35 + 2U < (longlong)puVar22 + (uVar26 - 1 >> 1) + 1)))) {
          uVar27 = 0;
        }
        else {
          uVar32 = (uVar31 - 1 >> 1) + 1;
          uVar31 = uVar32 & 0xfffffffffffffff0;
          uVar27 = uVar31 * 2;
          uVar34 = 0;
          do {
            cVar2 = *(char *)(lVar35 + 0x20 + uVar34 * 2);
            cVar30 = *(char *)(lVar35 + 0x1e + uVar34 * 2);
            cVar3 = *(char *)(lVar35 + 0x1c + uVar34 * 2);
            cVar4 = *(char *)(lVar35 + 0x1a + uVar34 * 2);
            cVar5 = *(char *)(lVar35 + 0x18 + uVar34 * 2);
            cVar6 = *(char *)(lVar35 + 0x16 + uVar34 * 2);
            cVar7 = *(char *)(lVar35 + 0x14 + uVar34 * 2);
            cVar8 = *(char *)(lVar35 + 0x12 + uVar34 * 2);
            cVar9 = *(char *)(lVar35 + 0x10 + uVar34 * 2);
            cVar10 = *(char *)(lVar35 + 0xe + uVar34 * 2);
            cVar11 = *(char *)(lVar35 + 0xc + uVar34 * 2);
            cVar12 = *(char *)(lVar35 + 10 + uVar34 * 2);
            cVar13 = *(char *)(lVar35 + 8 + uVar34 * 2);
            cVar14 = *(char *)(lVar35 + 6 + uVar34 * 2);
            cVar15 = *(char *)(lVar35 + 4 + uVar34 * 2);
            cVar16 = *(char *)(lVar35 + 2 + uVar34 * 2);
            auVar36[0] = (-((char)(cVar16 * '\x02') < '\0') & 9U) + cVar16;
            auVar36[1] = (-((char)(cVar15 * '\x02') < '\0') & 9U) + cVar15;
            auVar36[2] = (-((char)(cVar14 * '\x02') < '\0') & 9U) + cVar14;
            auVar36[3] = (-((char)(cVar13 * '\x02') < '\0') & 9U) + cVar13;
            auVar36[4] = (-((char)(cVar12 * '\x02') < '\0') & 9U) + cVar12;
            auVar36[5] = (-((char)(cVar11 * '\x02') < '\0') & 9U) + cVar11;
            auVar36[6] = (-((char)(cVar10 * '\x02') < '\0') & 9U) + cVar10;
            auVar36[7] = (-((char)(cVar9 * '\x02') < '\0') & 9U) + cVar9;
            auVar36[8] = (-((char)(cVar8 * '\x02') < '\0') & 9U) + cVar8;
            auVar36[9] = (-((char)(cVar7 * '\x02') < SUB161((undefined1  [16])0x0,9)) & 9U) + cVar7;
            auVar36[10] = (-((char)(cVar6 * '\x02') < SUB161((undefined1  [16])0x0,10)) & 9U) +
                          cVar6;
            auVar36[0xb] = (-((char)(cVar5 * '\x02') < SUB161((undefined1  [16])0x0,0xb)) & 9U) +
                           cVar5;
            auVar36[0xc] = (-((char)(cVar4 * '\x02') < SUB161((undefined1  [16])0x0,0xc)) & 9U) +
                           cVar4;
            auVar36[0xd] = (-((char)(cVar3 * '\x02') < SUB161((undefined1  [16])0x0,0xd)) & 9U) +
                           cVar3;
            auVar36[0xe] = (-((char)(cVar30 * '\x02') < SUB161((undefined1  [16])0x0,0xe)) & 9U) +
                           cVar30;
            auVar36[0xf] = (-((char)(cVar2 * '\x02') < SUB161((undefined1  [16])0x0,0xf)) & 9U) +
                           cVar2;
            auVar36 = psllw(auVar36,4);
            cVar2 = *(char *)(lVar35 + 0x21 + uVar34 * 2);
            cVar30 = *(char *)(lVar35 + 0x1f + uVar34 * 2);
            cVar3 = *(char *)(lVar35 + 0x1d + uVar34 * 2);
            cVar4 = *(char *)(lVar35 + 0x1b + uVar34 * 2);
            cVar5 = *(char *)(lVar35 + 0x19 + uVar34 * 2);
            cVar6 = *(char *)(lVar35 + 0x17 + uVar34 * 2);
            cVar7 = *(char *)(lVar35 + 0x15 + uVar34 * 2);
            cVar8 = *(char *)(lVar35 + 0x13 + uVar34 * 2);
            cVar9 = *(char *)(lVar35 + 0x11 + uVar34 * 2);
            cVar10 = *(char *)(lVar35 + 0xf + uVar34 * 2);
            cVar11 = *(char *)(lVar35 + 0xd + uVar34 * 2);
            cVar12 = *(char *)(lVar35 + 0xb + uVar34 * 2);
            cVar13 = *(char *)(lVar35 + 9 + uVar34 * 2);
            cVar14 = *(char *)(lVar35 + 7 + uVar34 * 2);
            cVar15 = *(char *)(lVar35 + 5 + uVar34 * 2);
            cVar16 = *(char *)(lVar35 + 3 + uVar34 * 2);
            auVar37[0] = (-((char)(cVar16 * '\x02') < '\0') & 9U) + cVar16;
            auVar37[1] = (-((char)(cVar15 * '\x02') < '\0') & 9U) + cVar15;
            auVar37[2] = (-((char)(cVar14 * '\x02') < '\0') & 9U) + cVar14;
            auVar37[3] = (-((char)(cVar13 * '\x02') < '\0') & 9U) + cVar13;
            auVar37[4] = (-((char)(cVar12 * '\x02') < '\0') & 9U) + cVar12;
            auVar37[5] = (-((char)(cVar11 * '\x02') < '\0') & 9U) + cVar11;
            auVar37[6] = (-((char)(cVar10 * '\x02') < '\0') & 9U) + cVar10;
            auVar37[7] = (-((char)(cVar9 * '\x02') < '\0') & 9U) + cVar9;
            auVar37[8] = (-((char)(cVar8 * '\x02') < '\0') & 9U) + cVar8;
            auVar37[9] = (-((char)(cVar7 * '\x02') < SUB161((undefined1  [16])0x0,9)) & 9U) + cVar7;
            auVar37[10] = (-((char)(cVar6 * '\x02') < SUB161((undefined1  [16])0x0,10)) & 9U) +
                          cVar6;
            auVar37[0xb] = (-((char)(cVar5 * '\x02') < SUB161((undefined1  [16])0x0,0xb)) & 9U) +
                           cVar5;
            auVar37[0xc] = (-((char)(cVar4 * '\x02') < SUB161((undefined1  [16])0x0,0xc)) & 9U) +
                           cVar4;
            auVar37[0xd] = (-((char)(cVar3 * '\x02') < SUB161((undefined1  [16])0x0,0xd)) & 9U) +
                           cVar3;
            auVar37[0xe] = (-((char)(cVar30 * '\x02') < SUB161((undefined1  [16])0x0,0xe)) & 9U) +
                           cVar30;
            auVar37[0xf] = (-((char)(cVar2 * '\x02') < SUB161((undefined1  [16])0x0,0xf)) & 9U) +
                           cVar2;
            *(undefined1 (*) [16])((longlong)puVar22 + (uVar34 & 0x7ffffffffffffff0)) =
                 auVar37 & auVar18 | auVar36 & auVar17;
            uVar34 = uVar34 + 0x10;
          } while (uVar31 != uVar34);
          if (uVar32 == uVar31) goto LAB_14007ba0c;
        }
        uVar31 = (uVar27 + 2 >> 1) - 1;
        pbVar20 = (byte *)((longlong)puVar22 + (uVar27 >> 1));
        do {
          cVar2 = *(char *)(lVar35 + 2 + uVar27);
          cVar30 = *(char *)(lVar35 + 3 + uVar27);
          *pbVar20 = ((char)(cVar30 * '\x02') >> 7 & 9U) + cVar30 & 0xf |
                     (((char)(cVar2 * '\x02') >> 7 & 9U) + cVar2) * '\x10';
          uVar27 = uVar27 + 2;
          uVar31 = uVar31 + 1;
          pbVar20 = pbVar20 + 1;
        } while (uVar27 < uVar26);
      }
LAB_14007ba0c:
      *(undefined1 *)((longlong)puVar22 + uVar31) = 0;
    }
    FUN_14000d980((longlong *)pauVar23,puVar22,(ulonglong)uVar33,'\0',FUN_14000e210);
    uVar24 = 0;
    break;
  case 0xa9:
    if (param_1 == 0) {
      pauVar23 = (undefined1 (*) [16])FUN_140002c10(0x38);
    }
    else {
      pauVar23 = (undefined1 (*) [16])FUN_14001cfd0(param_1,0x38);
    }
    uVar24 = 0;
    if (pauVar23 == (undefined1 (*) [16])0x0) {
      pauVar23 = (undefined1 (*) [16])0x0;
    }
    else {
      pauVar23[2] = (undefined1  [16])0x0;
      *pauVar23 = (undefined1  [16])0x0;
      pauVar23[1] = (undefined1  [16])0x0;
      *(undefined8 *)pauVar23[3] = 0;
      *(longlong *)(pauVar23[2] + 8) = param_1;
      *(undefined2 *)(*pauVar23 + 8) = 4;
      *(ulonglong *)*pauVar23 = (ulonglong)(*(char *)(*(longlong *)(param_2 + 8) + 4) == '\0');
    }
  }
switchD_14007b53b_caseD_75:
  *param_5 = pauVar23;
                    /* WARNING: Read-only address (ram,0x0001400fbd60) is written */
                    /* WARNING: Read-only address (ram,0x0001400fbd70) is written */
  return uVar24;
}

