
long FUN_010143ac(undefined8 param_1,double param_2,uint *param_3,arg param_4,va_list *param_5,
                 arg *param_6,wchar_t *param_7)

{
  bool bVar1;
  uint *puVar2;
  bool bVar3;
  bool bVar4;
  uint uVar5;
  undefined1 auVar6 [32];
  undefined1 auVar7 [16];
  undefined1 auVar8 [16];
  undefined1 auVar9 [16];
  undefined1 auVar10 [16];
  undefined1 auVar11 [16];
  undefined1 auVar12 [16];
  undefined1 auVar13 [16];
  undefined1 auVar14 [16];
  undefined1 auVar15 [16];
  undefined1 auVar16 [16];
  undefined1 auVar17 [16];
  undefined1 auVar18 [16];
  undefined1 auVar19 [16];
  undefined1 auVar20 [16];
  undefined1 auVar21 [16];
  undefined1 auVar22 [16];
  f64 fVar23;
  undefined1 auVar24 [16];
  undefined1 auVar25 [16];
  undefined1 auVar26 [16];
  undefined1 auVar27 [16];
  undefined1 auVar28 [16];
  undefined1 auVar29 [16];
  undefined1 auVar30 [16];
  undefined1 auVar31 [16];
  undefined1 auVar32 [16];
  undefined1 auVar33 [16];
  undefined1 auVar34 [16];
  undefined1 auVar35 [16];
  undefined1 auVar36 [16];
  undefined1 auVar37 [16];
  undefined1 auVar38 [16];
  undefined1 auVar39 [16];
  undefined1 auVar40 [16];
  undefined1 auVar41 [16];
  undefined1 auVar42 [16];
  undefined1 auVar43 [16];
  undefined1 auVar44 [16];
  undefined1 auVar45 [16];
  undefined1 auVar46 [16];
  undefined1 auVar47 [16];
  undefined1 auVar48 [16];
  undefined1 auVar49 [16];
  undefined1 auVar50 [16];
  bool bVar51;
  arg aVar52;
  ulong uVar53;
  uint uVar57;
  arg aVar54;
  undefined *puVar55;
  int iVar58;
  int iVar59;
  int iVar60;
  int *piVar56;
  byte *pbVar61;
  va_list pcVar62;
  byte *pbVar63;
  byte *pbVar64;
  byte bVar65;
  byte *pbVar66;
  char *pcVar67;
  long lVar68;
  undefined4 *puVar69;
  int iVar70;
  ulong uVar71;
  uint uVar73;
  uint uVar74;
  uint *puVar72;
  uint *puVar75;
  ulong uVar76;
  uint uVar77;
  ulong uVar78;
  ulong uVar79;
  uint uVar80;
  uint *puVar81;
  int iVar82;
  ulong uVar83;
  long lVar84;
  uint *puVar85;
  uint *puVar86;
  long lVar87;
  int iVar89;
  long lVar88;
  long lVar90;
  char *pcVar91;
  wchar_t *pwVar92;
  ulong uVar93;
  int *piVar94;
  bool bVar95;
  byte unaff_cr3;
  undefined1 in_vs0 [16];
  undefined1 auVar96 [16];
  undefined1 auVar97 [16];
  double in_vs1;
  undefined8 in_vs2;
  undefined8 in_vs25;
  undefined8 in_vs26;
  undefined8 in_vs27;
  undefined8 in_vs28;
  double dVar98;
  undefined1 auVar99 [16];
  undefined8 in_vs30;
  undefined8 in_vs31;
  undefined1 in_vs34 [16];
  undefined1 auVar100 [16];
  undefined1 auVar101 [16];
  undefined1 auVar102 [16];
  undefined4 uVar103;
  undefined4 uVar104;
  undefined4 uVar105;
  undefined4 uVar106;
  undefined4 uVar107;
  undefined4 uVar108;
  undefined4 uVar109;
  undefined4 uVar110;
  undefined4 auStack_12f0 [928];
  uint local_404;
  undefined1 auStack_34c [4];
  arg local_348 [3];
  undefined1 local_329;
  arg local_328;
  undefined1 auStack_31e [11];
  byte local_313;
  byte local_312 [8];
  byte local_30a;
  byte abStack_309 [13];
  uint local_2fc;
  uint local_2f8 [136];
  
  bVar3 = param_3 == (uint *)0x0;
                    /* Unresolved local var: uint32_t[126] big@[???]
                       Unresolved local var: wchar_t e2@[???]
                       Unresolved local var: char[22] buf@[???]
                       Unresolved local var: char[12] ebuf0@[???]
                       Unresolved local var: char * ebuf@[???]
                       Unresolved local var: wchar_t pl@[???]
                       Unresolved local var: char * prefix@[???]
                       Unresolved local var: uint32_t * a@[???]
                       Unresolved local var: uint32_t * r@[???]
                       Unresolved local var: uint32_t * z@[???]
                       Unresolved local var: uint32_t * d@[???]
                       Unresolved local var: wchar_t i@[???]
                       Unresolved local var: wchar_t e@[???]
                       Unresolved local var: wchar_t j@[???]
                       Unresolved local var: wchar_t l@[???]
                       Unresolved local var: char * estr@[???]
                       Unresolved local var: char * s@[???] */
  lVar84 = 0;
  auVar99 = (undefined1  [16])0x0;
  uVar107 = 10;
  uVar108 = 1;
  uVar109 = 1;
  uVar110 = 1;
  uVar103 = 0;
  uVar104 = 1;
  uVar105 = 2;
  uVar106 = 3;
  bVar51 = false;
LAB_010145c8:
  uVar93 = 0;
LAB_010145cc:
  pcVar91 = (char *)param_4;
  if (0x7fffffff - (int)lVar84 < (int)uVar93) goto LAB_01016008;
  bVar65 = *pcVar91;
  lVar84 = uVar93 + lVar84;
  iVar59 = (int)lVar84;
  if (bVar65 != 0) {
    aVar52.p = pcVar91;
    while (param_4 = aVar52, bVar65 != 0) {
      if (bVar65 == 0x25) {
        pbVar64 = (byte *)((long)aVar52.p + -1);
        goto LAB_0101461c;
      }
      bVar65 = *(byte *)((long)aVar52.p + 1);
      aVar52.i = aVar52.i + 1;
    }
    goto LAB_01014644;
  }
  if (!bVar3) goto LAB_0101601c;
  if (!bVar51) goto LAB_01016124;
  lVar84 = 9;
  uVar93 = 1;
  lVar68 = 0;
  pwVar92 = param_7;
  goto LAB_010160e8;
  while( true ) {
    aVar52.i = aVar52.i + 1;
    param_4.i = (long)pbVar64 + 3;
    pbVar64 = pbVar64 + 2;
    if (*(byte *)param_4.p != 0x25) break;
LAB_0101461c:
    if (pbVar64[2] != 0x25) break;
  }
LAB_01014644:
  uVar93 = aVar52.i - (long)pcVar91;
  if ((long)(0x7fffffffU - lVar84 & 0xffffffff) < (long)uVar93) goto LAB_01016008;
  if ((!bVar3) && ((*param_3 & 0x20) == 0)) {
    FUN_010167d0(pcVar91,(long)(int)uVar93,param_3);
  }
  if ((uVar93 & 0xffffffff) != 0) goto LAB_010145cc;
  uVar53 = 0xffffffffffffffff;
  pbVar64 = (byte *)((long)param_4.p + 1);
  uVar93 = (ulong)*pbVar64;
  uVar71 = uVar93 - 0x30;
  if (((uVar71 & 0xffffffff) < 10) && (*(byte *)((long)param_4.p + 2) == 0x24)) {
    pbVar64 = (byte *)((long)param_4.p + 3);
    uVar93 = (ulong)*pbVar64;
    bVar51 = true;
    uVar53 = uVar71;
  }
  uVar74 = 0;
  if ((uVar93 - 0x20 & 0xffffffff) < 0x20) {
    uVar73 = (uint)(uVar93 - 0x20);
    while (uVar73 = 1 << (uVar73 & 0x3f), (uVar73 & 0x12889) != 0) {
      pbVar64 = pbVar64 + 1;
      uVar93 = (ulong)*pbVar64;
      uVar74 = uVar73 | uVar74;
      if (0x1f < (uVar93 - 0x20 & 0xffffffff)) break;
      uVar73 = (uint)(uVar93 - 0x20);
    }
  }
  if (uVar93 == 0x2a) {
    pbVar61 = pbVar64 + 1;
    uVar93 = (ulong)*pbVar61 - 0x30;
    if (((uVar93 & 0xffffffff) < 10) && (pbVar64[2] == 0x24)) {
      if (bVar3) {
        uVar71 = 0;
        *(undefined4 *)((long)param_7 + (uVar93 * 4 & 0x3fffffffc)) = 10;
      }
      else {
        uVar71 = (ulong)*(uint *)((long)&param_6->i + (uVar93 * 8 & 0x7fffffff8) + 4);
      }
      pbVar61 = pbVar64 + 3;
      bVar51 = true;
    }
    else {
      if (bVar51) goto LAB_0101615c;
      if (bVar3) {
        uVar71 = 0;
        bVar51 = false;
        pbVar64 = pbVar61;
        goto LAB_0101481c;
      }
      pcVar62 = *param_5;
      *param_5 = pcVar62 + 8;
      uVar71 = (ulong)*(uint *)(pcVar62 + 4);
      bVar51 = false;
    }
    pbVar64 = pbVar61;
    if ((int)uVar71 < 0) {
      uVar74 = uVar74 | 0x2000;
      uVar71 = -uVar71;
    }
  }
  else {
                    /* Unresolved local var: wchar_t i@[???] */
    uVar93 = uVar93 - 0x30;
    uVar71 = 0;
    if ((uVar93 & 0xffffffff) < 10) {
      do {
        while (0xccccccc < (uVar71 & 0xffffffff)) {
          pbVar64 = pbVar64 + 1;
          uVar71 = 0xffffffffffffffff;
          uVar93 = (ulong)*pbVar64 - 0x30;
          if (9 < (uVar93 & 0xffffffff)) goto LAB_01016008;
        }
        uVar78 = uVar71 * 10;
        uVar71 = uVar78 + uVar93;
        bVar95 = ((uVar78 ^ 0x7fffffff) & 0xffffffff) < (uVar93 & 0xffffffff);
        if (bVar95) {
          uVar71 = 0xffffffffffffffff;
        }
        pbVar64 = pbVar64 + 1;
        uVar93 = (ulong)*pbVar64 - 0x30;
      } while ((uVar93 & 0xffffffff) < 10);
      if (bVar95) goto LAB_01016008;
    }
  }
LAB_0101481c:
  if (*pbVar64 == 0x2e) {
    pbVar66 = pbVar64 + 1;
    if ((ulong)*pbVar66 == 0x2a) {
      pbVar66 = pbVar64 + 2;
      uVar93 = (ulong)*pbVar66 - 0x30;
      if (((uVar93 & 0xffffffff) < 10) && (pbVar64[3] == 0x24)) {
        if (bVar3) {
          pbVar61 = (byte *)0x0;
          *(undefined4 *)((long)param_7 + (uVar93 * 4 & 0x3fffffffc)) = 10;
        }
        else {
          pbVar61 = (byte *)(ulong)*(uint *)((long)&param_6->i + (uVar93 * 8 & 0x7fffffff8) + 4);
        }
        pbVar66 = pbVar64 + 4;
      }
      else {
        if (bVar51) goto LAB_0101615c;
        if (bVar3) {
          pbVar61 = (byte *)0x0;
        }
        else {
          pcVar62 = *param_5;
          *param_5 = pcVar62 + 8;
          pbVar61 = (byte *)(ulong)*(uint *)(pcVar62 + 4);
        }
      }
      unaff_cr3 = (-1 < (int)pbVar61) << 2;
      pbVar64 = pbVar66;
    }
    else {
                    /* Unresolved local var: wchar_t i@[???] */
      uVar93 = (ulong)*pbVar66 - 0x30;
      pbVar61 = (byte *)0x0;
      unaff_cr3 = ((unaff_cr3 >> 2 & 1) == (unaff_cr3 >> 2 & 1)) << 2;
      if ((uVar93 & 0xffffffff) < 10) {
        pbVar61 = (byte *)0x0;
        do {
          uVar76 = (long)pbVar61 * 10;
          uVar78 = (ulong)pbVar61 & 0xffffffff;
          pbVar64 = pbVar66 + 1;
          pbVar66 = pbVar66 + 1;
          pbVar61 = (byte *)(uVar76 + uVar93);
          if (((uVar76 ^ 0x7fffffff) & 0xffffffff) < (uVar93 & 0xffffffff)) {
            pbVar61 = (byte *)0xffffffffffffffff;
          }
          if (0xccccccc < uVar78) {
            pbVar61 = (byte *)0xffffffffffffffff;
          }
          uVar93 = (ulong)*pbVar64 - 0x30;
        } while ((uVar93 & 0xffffffff) < 10);
      }
      pbVar64 = pbVar66;
    }
  }
  else {
    unaff_cr3 = (unaff_cr3 >> 2 & 1 ^ unaff_cr3 >> 2 & 1) << 2;
    pbVar61 = (byte *)0xffffffffffffffff;
  }
  iVar58 = (int)pbVar61;
  uVar93 = 0;
  pbVar64 = pbVar64 + -1;
  do {
    pbVar66 = pbVar64;
    uVar78 = uVar93;
    pbVar64 = pbVar66 + 1;
    iVar82 = 0x16;
    if (((ulong)*pbVar64 - 0x7b & 0xff) < 0xc6) goto LAB_0101600c;
    bVar65 = (&DAT_010002e9)[uVar78 * 0x3a + (ulong)*pbVar64];
    uVar93 = (ulong)bVar65;
  } while ((uVar93 - 1 & 0xff) < 8);
  param_4.i = (long)pbVar66 + 2;
  if (uVar93 == 0x1b) {
    if (-1 < (int)uVar53) goto LAB_0101600c;
    uVar93 = 0;
    if (bVar3) goto LAB_010145cc;
  }
  else {
    if (uVar93 == 0) goto LAB_0101600c;
    if ((int)uVar53 < 0) {
      if (bVar3) {
LAB_01016124:
        iVar59 = 0;
        goto LAB_0101601c;
      }
      pop_arg(&local_328,(uint)bVar65,param_5);
    }
    else {
      if (bVar3) goto LAB_01015ffc;
      local_328.i = (uintmax_t)&((arg *)param_6[uVar53 & 0xffffffff].i)->i;
    }
  }
  if ((*param_3 & 0x20) != 0) goto LAB_01016018;
  bVar65 = *pbVar64;
  uVar73 = (uint)uVar78;
  local_404 = uVar74 & 0xfffeffff;
  uVar53 = (ulong)bVar65;
  if ((bVar65 & 0xf) == 3 && uVar73 != 0) {
    uVar53 = (ulong)bVar65 & 0xd3;
  }
  uVar57 = local_404;
  if ((uVar74 & 0x2000) == 0) {
    uVar57 = uVar74;
  }
  uVar74 = (uint)uVar53;
  iVar89 = (int)uVar71;
  aVar52.i = (uintmax_t)&local_328;
  if (uVar74 < 0x65) {
    if (uVar74 < 0x53) {
      if (((uVar53 - 0x45 & 0xffffffff) < 3) || (uVar53 == 0x41)) {
LAB_01014b3c:
        bVar95 = iVar58 < 0;
        if ((bool)(bVar95 & unaff_cr3 >> 2)) goto LAB_01016008;
        pbVar64 = (byte *)0x0;
        local_2fc = 0;
        if ((long)local_328.i < 0) {
          auVar102._0_8_ = local_328.i;
          auVar102._8_8_ = in_vs31;
          auVar101._0_8_ = local_328.i;
          auVar101._8_8_ = in_vs31;
          xsnegdpOp(auVar102,auVar101);
          pcVar91 = "-0X+0X 0X-0x+0x 0x";
LAB_01014c1c:
          uVar78 = 1;
          bVar1 = false;
        }
        else {
          if ((uVar57 & 0x800) != 0) {
            pcVar91 = "+0X 0X-0x+0x 0x";
            goto LAB_01014c1c;
          }
          uVar78 = (ulong)uVar57 & 1;
          bVar1 = (uVar57 & 1) == 0;
          pcVar91 = " 0X-0x+0x 0x";
          if ((uVar57 & 1) == 0) {
            pcVar91 = "0X+0X 0X-0x+0x 0x";
          }
        }
        if (((arg *)local_328.i == (arg *)0x7ff0000000000000) ||
           (0x7ff0000000000000 < (local_328.i & 0x7fffffffffffffff))) {
                    /* Unresolved local var: char * s@[???] */
          uVar93 = uVar78 + 3;
          FUN_010162e4(param_3,0x20,(long)iVar89,uVar93,(long)(int)local_404);
          uVar74 = *param_3;
          if ((uVar74 & 0x20) == 0) {
            FUN_010167d0(pcVar91,uVar78,param_3);
            uVar74 = *param_3;
          }
          if ((uVar74 & 0x20) == 0) {
            puVar55 = &DAT_010002e6;
            if ((uVar53 & 0x20) == 0) {
              puVar55 = &DAT_010002ea;
            }
            FUN_010167d0(puVar55,3,param_3);
          }
          FUN_010162e4(param_3,0x20,(long)iVar89,uVar93,(long)(int)(uVar57 ^ 0x2000));
          if (uVar93 < (uVar71 & 0xffffffff)) {
            uVar93 = uVar71;
          }
          goto LAB_010145cc;
        }
        fVar23 = frexp((f64)local_328.f,(c_int *)&local_2fc);
        iVar59 = SUB84(fVar23,0);
        auVar44._0_8_ = 2;
        auVar44._8_8_ = in_vs30;
        xscvsxddpOp(auVar44,in_vs0);
        auVar100._0_8_ = fVar23;
        auVar100._8_8_ = in_vs1;
        xsmuldpOp(auVar100,in_vs0,in_vs0);
        dVar98 = auVar99._0_8_;
        auVar96._8_8_ = in_vs0._8_8_;
        uVar73 = (uint)uVar78;
        if (in_vs0._0_8_ == dVar98) {
          if ((uVar53 | 0x20) == 0x61) goto LAB_01014da0;
          if (bVar95) {
            pbVar61 = (byte *)0x6;
          }
          uVar93 = (ulong)local_2fc;
        }
        else {
          uVar93 = (ulong)local_2fc;
          local_2fc = local_2fc - 1;
          if ((uVar53 | 0x20) == 0x61) {
LAB_01014da0:
                    /* Unresolved local var: long double round@[???]
                       Unresolved local var: wchar_t re@[???] */
            lVar68 = 9;
            if ((uVar53 & 0x20) == 0) {
              lVar68 = 0;
            }
            if (((ulong)pbVar61 & 0xffffffff) < 0xc) {
              auVar102 = ZEXT416(8);
              in_vs34 = auVar102 | auVar102 << 0x20 | auVar102 << 0x40 | auVar102 << 0x60;
              auVar13._0_8_ = fVar23;
              auVar13._8_8_ = in_vs1;
              auVar47._0_8_ = 2;
              auVar47._8_8_ = in_vs30;
              xscvsxddpOp(auVar47,auVar13);
              auVar32._0_8_ = param_2;
              auVar32._8_8_ = in_vs2;
              xvcvsxwdpOp(in_vs34,auVar32);
              lVar90 = (0xbU - (long)pbVar61 & 0xffffffff) + 1;
              auVar14._0_8_ = fVar23;
              auVar14._8_8_ = in_vs1;
              auVar15._0_8_ = fVar23;
              auVar15._8_8_ = in_vs1;
              auVar33._0_8_ = param_2;
              auVar33._8_8_ = in_vs2;
              xsmuldpOp(auVar33,auVar14,auVar15);
              do {
                auVar34._0_8_ = param_2;
                auVar34._8_8_ = in_vs2;
                auVar41._0_8_ = 0x10;
                auVar41._8_8_ = in_vs27;
                xscvsxddpOp(auVar41,auVar34);
                auVar16._0_8_ = fVar23;
                auVar16._8_8_ = in_vs1;
                auVar17._0_8_ = fVar23;
                auVar17._8_8_ = in_vs1;
                auVar35._0_8_ = param_2;
                auVar35._8_8_ = in_vs2;
                xsmuldpOp(auVar16,auVar35,auVar17);
                lVar90 = lVar90 + -1;
              } while (lVar90 != 0);
              if (pcVar91[lVar68] == '-') {
                xsnegdpOp(in_vs0,in_vs0);
                auVar18._0_8_ = fVar23;
                auVar18._8_8_ = in_vs1;
                xssubdpOp(in_vs0,auVar18,in_vs0);
                in_vs0._8_8_ = auVar96._8_8_ + in_vs1;
                xsnegdpOp(in_vs0,in_vs0);
              }
              else {
                in_vs0._8_8_ = auVar96._8_8_ + in_vs1;
                auVar22._0_8_ = fVar23;
                auVar22._8_8_ = in_vs1;
                xssubdpOp(in_vs0,auVar22,in_vs0);
              }
            }
                    /* Unresolved local var: uint64_t y@[???] */
            if (local_2fc == 0) {
              local_313 = 0x30;
              pbVar64 = &local_313;
            }
            else {
              uVar93 = (ulong)((local_2fc ^ (int)local_2fc >> 0x1f) - ((int)local_2fc >> 0x1f));
              pbVar64 = local_312;
              do {
                bVar95 = 9 < uVar93;
                pbVar64 = pbVar64 + -1;
                *pbVar64 = (char)uVar93 + (char)(uVar93 / 10) * -10 | 0x30;
                uVar93 = uVar93 / 10;
              } while (bVar95);
            }
            pbVar61 = pbVar64 + -2;
            *pbVar61 = (char)uVar53 + 0xf;
            bVar65 = 0x2b;
            if ((int)local_2fc < 0) {
              bVar65 = 0x2d;
            }
            pbVar64[-1] = bVar65;
            pbVar64 = local_312;
            do {
              auVar19._0_8_ = fVar23;
              auVar19._8_8_ = in_vs1;
                    /* Unresolved local var: wchar_t x@[???] */
              xscvdpsxwsOp(in_vs0,auVar19);
              auVar20._0_8_ = fVar23;
              auVar20._8_8_ = in_vs1;
              auVar42._0_8_ = 0x10;
              auVar42._8_8_ = in_vs27;
              xscvsxddpOp(auVar42,auVar20);
              param_2 = (double)(long)iVar59;
              auVar36._0_8_ = param_2;
              auVar36._8_8_ = in_vs2;
              auVar37._0_8_ = param_2;
              auVar37._8_8_ = in_vs2;
              xscvsxddpOp(auVar36,auVar37);
              pbVar66 = pbVar64 + 1;
              *pbVar64 = "0123456789ABCDEF-0X+0X 0X-0x+0x 0x"[iVar59] | (byte)(uVar53 & 0x20);
              auVar38._0_8_ = param_2;
              auVar38._8_8_ = in_vs2;
              xssubdpOp(in_vs0,auVar38,in_vs0);
              auVar21._0_8_ = fVar23;
              auVar21._8_8_ = in_vs1;
              xsmuldpOp(auVar21,in_vs0,in_vs0);
              bVar95 = in_vs0._0_8_ != dVar98;
              if (((long)pbVar66 - (long)local_312 == 1) &&
                 (bVar95 || (0 < iVar58 || (uVar57 >> 3 & 1) != 0))) {
                pbVar66 = pbVar64 + 2;
                pbVar64[1] = 0x2e;
              }
              pbVar64 = pbVar66;
            } while (bVar95);
            lVar90 = (long)local_312 - (long)pbVar61;
            if ((long)iVar58 <= (long)(0x7ffffffd - (lVar90 + (uVar78 | 2)))) {
              lVar88 = (long)pbVar66 - (long)local_312;
              iVar82 = (int)lVar90;
              lVar87 = (long)iVar89;
              iVar70 = (iVar82 - (int)local_312) + (int)pbVar66;
              if (lVar88 + -2 < (long)iVar58 && iVar58 != 0) {
                iVar70 = iVar58 + iVar82 + 2;
              }
              iVar58 = iVar70 + (uVar73 | 2);
              uVar93 = (ulong)iVar58;
              FUN_010162e4(iVar59,param_2,param_3,0x20,lVar87,uVar93,(long)(int)uVar57);
              if ((*param_3 & 0x20) == 0) {
                FUN_010167d0(pcVar91 + lVar68,uVar78 | 2,param_3);
              }
              FUN_010162e4(param_3,0x30,lVar87,uVar93,(long)(int)(uVar57 ^ 0x10000));
              if ((*param_3 & 0x20) == 0) {
                FUN_010167d0(local_312,lVar88,param_3);
              }
              FUN_010162e4(param_3,0x30,(long)(iVar70 - ((int)lVar88 + iVar82)),0,0);
              if ((*param_3 & 0x20) == 0) {
                FUN_010167d0(pbVar61,lVar90,param_3);
              }
              FUN_010162e4(param_3,0x20,lVar87,uVar93,(long)(int)(uVar57 ^ 0x2000));
              if (iVar58 < iVar89) {
                uVar93 = uVar71;
              }
              goto LAB_010145cc;
            }
            goto LAB_01016008;
          }
          auVar43._0_8_ = 0x41b0000000000000;
          auVar43._8_8_ = in_vs28;
          xsmuldpOp(in_vs0,auVar43,in_vs0);
          uVar93 = uVar93 - 0x1d;
          if (bVar95) {
            pbVar61 = (byte *)0x6;
          }
          local_2fc = (uint)uVar93;
        }
        uVar74 = uVar74 | 0x20;
        lVar68 = 0x120;
        if ((int)uVar93 < 0) {
          lVar68 = 0;
        }
        puVar85 = (uint *)((long)local_2f8 + lVar68);
        pbVar66 = abStack_309 + lVar68 + 0xd;
        do {
          pbVar63 = pbVar66;
          auVar7._0_8_ = fVar23;
          auVar7._8_8_ = in_vs1;
          xscvdpuxwsOp(in_vs0,auVar7);
          param_2 = (double)((ulong)fVar23 & 0xffffffff);
          *(int *)(pbVar63 + 4) = iVar59;
          auVar8._0_8_ = fVar23;
          auVar8._8_8_ = in_vs1;
          auVar40._0_8_ = 1000000000;
          auVar40._8_8_ = in_vs26;
          xscvsxddpOp(auVar40,auVar8);
          auVar24._0_8_ = param_2;
          auVar24._8_8_ = in_vs2;
          auVar25._0_8_ = param_2;
          auVar25._8_8_ = in_vs2;
          xscvuxddpOp(auVar24,auVar25);
          auVar26._0_8_ = param_2;
          auVar26._8_8_ = in_vs2;
          xssubdpOp(in_vs0,auVar26,in_vs0);
          auVar9._0_8_ = fVar23;
          auVar9._8_8_ = in_vs1;
          xsmuldpOp(auVar9,in_vs0,in_vs0);
          pbVar66 = pbVar63 + 4;
        } while (in_vs0._0_8_ != dVar98);
        puVar75 = (uint *)(pbVar63 + 8);
        puVar86 = puVar85;
        if (0 < (int)uVar93) {
          do {
                    /* Unresolved local var: uint32_t carry@[???]
                       Unresolved local var: wchar_t sh@[???] */
            uVar76 = 0x1d;
            if ((uVar93 & 0xffffffff) < 0x1d) {
              uVar76 = uVar93;
            }
            if (puVar86 <= puVar75 + -1) {
              uVar93 = 0;
              puVar72 = puVar75;
              do {
                puVar2 = puVar72 + -1;
                    /* Unresolved local var: uint64_t x@[???] */
                uVar79 = ((ulong)*puVar2 << (uVar76 & 0x7f)) + uVar93;
                uVar93 = uVar79 / 1000000000;
                *puVar2 = (int)uVar79 + (uint)uVar93 * -1000000000;
                puVar81 = puVar72 + -2;
                puVar72 = puVar2;
              } while (puVar86 <= puVar81);
              if (999999999 < uVar79) {
                puVar86 = puVar86 + -1;
                *puVar86 = (uint)uVar93;
              }
            }
            puVar72 = puVar75;
            do {
              puVar75 = puVar72;
              if (puVar75 <= puVar86) break;
              puVar72 = puVar75 + -1;
            } while (puVar75[-1] == 0);
            uVar93 = local_2fc - uVar76;
            local_2fc = (uint)uVar93;
          } while (0 < (int)local_2fc);
        }
        if ((int)uVar93 < 0) {
          do {
                    /* Unresolved local var: uint32_t carry@[???]
                       Unresolved local var: wchar_t sh@[???]
                       Unresolved local var: uint32_t * b@[???] */
            uVar76 = 9;
            if ((-uVar93 & 0xffffffff) < 9) {
              uVar76 = -uVar93;
            }
            if (puVar86 < puVar75) {
              uVar77 = (uint)uVar76;
              uVar80 = 0;
              puVar72 = puVar86 + -1;
              do {
                puVar2 = puVar72 + 1;
                    /* Unresolved local var: uint32_t rm@[???] */
                uVar5 = *puVar2;
                puVar81 = puVar72 + 2;
                *puVar2 = (uVar5 >> (uVar77 & 0x3f)) + uVar80;
                uVar80 = (uVar5 & ~(-1 << (uVar77 & 0x3f))) * (1000000000U >> (uVar77 & 0x3f));
                puVar72 = puVar2;
              } while (puVar81 < puVar75);
              lVar90 = 0;
              if (*puVar86 == 0) {
                lVar90 = 4;
              }
              if (uVar80 != 0) {
                *puVar75 = uVar80;
                puVar75 = puVar75 + 1;
              }
            }
            else {
              lVar90 = 0;
              if (*puVar86 == 0) {
                lVar90 = 4;
              }
            }
            puVar86 = (uint *)((long)puVar86 + lVar90);
            puVar72 = puVar86;
            if (uVar74 == 0x66) {
              puVar72 = puVar85;
            }
            if ((long)(((ulong)(pbVar61 + 0x19) & 0xffffffff) / 9 + 1) <
                (long)puVar75 - (long)puVar72 >> 2) {
              puVar75 = puVar72 + ((ulong)(pbVar61 + 0x19) & 0xffffffff) / 9 + 1;
            }
            uVar93 = local_2fc + uVar76;
            local_2fc = (uint)uVar93;
          } while ((int)local_2fc < 0);
        }
        uVar93 = 0;
        if (puVar86 < puVar75) {
          uVar93 = (ulong)((long)puVar85 - (long)puVar86) >> 2;
          uVar93 = uVar93 + (uVar93 & 0x1fffffff) * 8;
          if (9 < *puVar86) {
            uVar77 = 10;
            do {
              uVar77 = uVar77 * 10;
              uVar93 = uVar93 + 1;
            } while (uVar77 <= *puVar86);
          }
        }
        bVar95 = (int)pbVar61 != 0;
        uVar76 = uVar93;
        if ((uVar53 | 0x20) == 0x66) {
          uVar76 = 0;
        }
        pbVar66 = pbVar61 + (-(ulong)(uVar74 == 0x67 && bVar95) - uVar76);
        if ((long)(int)pbVar66 <
            ((long)puVar75 - (long)puVar85 >> 2) + ((long)puVar75 - (long)puVar85) * 2 + -9) {
                    /* Unresolved local var: uint32_t x@[???] */
          iVar58 = (int)(pbVar66 + 0x2400);
          uVar76 = (long)(iVar58 / 9 + (iVar58 >> 0x1f)) - ((long)iVar58 * 0x38e38e39 >> 0x3f);
          lVar90 = (long)(pbVar66 + 0x2400) - (uVar76 + (uVar76 & 0x1fffffff) * 8);
          uVar79 = 10;
          if ((int)lVar90 < 8) {
            auVar49._0_4_ = uVar107;
            auVar49._4_4_ = uVar108;
            auVar49._8_4_ = uVar109;
            auVar49._12_4_ = uVar110;
            auVar50._0_4_ = uVar107;
            auVar50._4_4_ = uVar108;
            auVar50._8_4_ = uVar109;
            auVar50._12_4_ = uVar110;
            auVar96._0_8_ = 7U - lVar90 & 0xffffffff;
            uVar79 = (0xbU - lVar90 & 0xfffffffc) - 4;
            lVar90 = ((uVar79 & 0xffffffff) >> 2) + 1;
            xxspltwOp(auVar96,in_vs34);
            auVar102 = auVar49 | auVar50;
            do {
              auVar101 = auVar102;
              auVar102 = ZEXT416(10);
              auVar102 = altv207_31(auVar101,auVar102 | auVar102 << 0x20 | auVar102 << 0x40 |
                                             auVar102 << 0x60);
              lVar90 = lVar90 + -1;
            } while (lVar90 != 0);
            auVar97._0_8_ = uVar79 & 0xffffffff;
            auVar97._8_8_ = auVar96._8_8_;
            xxspltwOp(auVar97,auVar97);
            auVar48._0_4_ = uVar103;
            auVar48._4_4_ = uVar104;
            auVar48._8_4_ = uVar105;
            auVar48._12_4_ = uVar106;
            auVar100 = vectorCompareGreaterThanUnsignedWord(auVar97 | auVar48,in_vs34);
            xxselOp(auVar102,auVar101,auVar100);
            xxpermdiOp(auVar100,auVar100,auVar102);
            auVar101 = altv207_31(auVar100,auVar102);
            xxspltwOp(auVar101,auVar102);
            in_vs34 = altv207_31(auVar101,auVar102);
            auVar6._0_16_ = in_vs34;
            auVar6._16_16_ = in_vs34;
            in_vs0 = auVar6._12_16_;
            uVar79 = (ulong)in_vs34._0_4_;
          }
          lVar90 = (long)(int)uVar76;
          uVar77 = puVar85[lVar90 + -0x3ff];
          puVar72 = puVar85 + lVar90 + -0x3ff;
                    /* Unresolved local var: long double round@[???]
                       Unresolved local var: long double small@[???] */
          uVar83 = uVar77 / uVar79;
          iVar58 = (int)uVar79;
          uVar76 = (ulong)uVar77 - (long)(int)uVar83 * (long)iVar58;
          iVar82 = (int)uVar76;
          if (iVar82 != 0 || puVar85 + lVar90 + -0x3fe != puVar75) {
            auVar45._0_8_ = 2;
            auVar45._8_8_ = in_vs30;
            xscvsxddpOp(auVar45,in_vs0);
            auVar39._0_8_ = 0x3cb0000000000000;
            auVar39._8_8_ = in_vs25;
            xsdivdpOp(in_vs0,auVar39,in_vs0);
            if (((uVar83 & 1) != 0) ||
               (((iVar58 == 1000000000 && (puVar86 < puVar72)) &&
                ((puVar85[lVar90 + -0x400] & 1) != 0)))) {
              auVar10._0_8_ = fVar23;
              auVar10._8_8_ = in_vs1;
              auVar46._0_8_ = 2;
              auVar46._8_8_ = in_vs30;
              xscvsxddpOp(auVar46,auVar10);
              in_vs0._8_8_ = in_vs0._8_8_ + in_vs1;
            }
            auVar102 = ZEXT416(1);
            in_vs34 = auVar102 | auVar102 << 0x20 | auVar102 << 0x40 | auVar102 << 0x60;
            auVar27._0_8_ = param_2;
            auVar27._8_8_ = in_vs2;
            xvcvsxwdpOp(in_vs34,auVar27);
            if (iVar82 != (int)(uVar79 >> 1) || puVar85 + lVar90 + -0x3fe != puVar75) {
              param_2 = 1.5;
            }
            dVar98 = 0.5;
            if (uVar79 >> 1 <= (uVar76 & 0xffffffff)) {
              dVar98 = param_2;
            }
            iVar59 = SUB84(dVar98,0);
            if ((!bVar1) && (*pcVar91 == '-')) {
              param_2 = -NAN;
              auVar28._0_8_ = 0xffffffffffffffff;
              auVar28._8_8_ = in_vs2;
              auVar29._0_8_ = 0xffffffffffffffff;
              auVar29._8_8_ = in_vs2;
              xscvsxddpOp(auVar28,auVar29);
              auVar30._0_8_ = 0xffffffffffffffff;
              auVar30._8_8_ = in_vs2;
              xsmuldpOp(in_vs0,auVar30,in_vs0);
              auVar11._0_8_ = dVar98;
              auVar11._8_8_ = in_vs1;
              auVar12._0_8_ = dVar98;
              auVar12._8_8_ = in_vs1;
              auVar31._0_8_ = 0xffffffffffffffff;
              auVar31._8_8_ = in_vs2;
              xsmuldpOp(auVar11,auVar31,auVar12);
            }
            in_vs1 = in_vs0._8_8_ + in_vs1;
            puVar85[lVar90 + -0x3ff] = uVar77 - iVar82;
            if (dVar98 != in_vs0._0_8_) {
              uVar77 = (uVar77 - iVar82) + iVar58;
              puVar85[lVar90 + -0x3ff] = uVar77;
              if (999999999 < uVar77) {
                puVar69 = (undefined4 *)((long)auStack_12f0 + lVar68 + lVar90 * 4);
                do {
                  puVar69[-1] = 0;
                  puVar72 = puVar69 + -2;
                  if (puVar72 < puVar86) {
                    puVar86 = puVar86 + -1;
                    *puVar86 = 0;
                  }
                  iVar58 = puVar69[-2];
                  puVar69[-2] = iVar58 + 1U;
                  puVar69 = puVar69 + -1;
                } while (999999999 < iVar58 + 1U);
              }
              uVar93 = (ulong)((long)puVar85 - (long)puVar86) >> 2;
              uVar93 = uVar93 + (uVar93 & 0x1fffffff) * 8;
              if (9 < *puVar86) {
                uVar77 = 10;
                do {
                  uVar77 = uVar77 * 10;
                  uVar93 = uVar93 + 1;
                } while (uVar77 <= *puVar86);
              }
            }
          }
          if (puVar72 + 1 < puVar75) {
            puVar75 = puVar72 + 1;
          }
        }
        do {
          puVar72 = puVar75;
          bVar1 = puVar86 < puVar72;
          unaff_cr3 = bVar1 << 2;
          if (!bVar1) break;
          puVar75 = puVar72 + -1;
        } while (puVar72[-1] == 0);
        iVar58 = (int)uVar93;
        if (uVar74 != 0x67) {
          uVar74 = uVar57 & 8;
        }
        else {
          pbVar66 = (byte *)0x1;
          if (bVar95) {
            pbVar66 = pbVar61;
          }
          bVar95 = iVar58 < (int)pbVar66;
          uVar53 = ((ulong)(bVar95 && -5 < iVar58) | 0xfffffffe) + uVar53;
          uVar76 = 0xffffffffffffffff;
          if (bVar95 && -5 < iVar58) {
            uVar76 = ~uVar93;
          }
          pbVar61 = pbVar66 + uVar76;
          uVar74 = uVar57 & 8;
          if ((uVar57 & 8) == 0) {
            uVar76 = 9;
            if (((bVar1) && (uVar74 = puVar72[-1], uVar74 != 0)) &&
               (uVar76 = 0,
               (((long)(int)uVar74 * -0x33333333 & 1U) << 0x1f |
               ((long)(int)uVar74 * -0x33333333 & 0xffffffffU) >> 1) < 0x1999999a)) {
              uVar77 = 10;
              uVar76 = 0;
              do {
                uVar77 = uVar77 * 10;
                uVar76 = uVar76 + 1;
              } while (uVar74 == (uVar74 / uVar77) * uVar77);
              uVar76 = uVar76 & 0xffffffff;
            }
            iVar82 = (int)pbVar61;
            lVar68 = ((long)puVar72 - (long)puVar85 >> 2) + ((long)puVar72 - (long)puVar85) * 2;
            if ((uVar53 & 0xffffffdf) != 0x46) {
              lVar68 = iVar58 + lVar68;
            }
            uVar76 = (lVar68 - uVar76) - 9;
            pbVar66 = (byte *)(uVar76 & ~((long)uVar76 >> 0x3f));
            pbVar61 = (byte *)(long)iVar82;
            if ((long)pbVar66 < (long)iVar82) {
              pbVar61 = pbVar66;
            }
            uVar74 = 0;
          }
        }
        iVar82 = (int)pbVar61;
        bVar95 = ((ulong)pbVar61 & 0xffffffff) == 0;
        iVar70 = 0x7ffffffd;
        if (bVar95 && uVar74 == 0) {
          iVar70 = 0x7ffffffe;
        }
        if (iVar82 <= iVar70) {
          iVar70 = iVar58 >> 0x1f;
          iVar60 = (int)(pbVar61 + (ulong)(iVar82 != 0 || uVar74 != 0) + 1);
          if ((uVar53 & 0xffffffdf) == 0x46) {
            if (0x7fffffff - iVar60 < iVar58) goto LAB_01016008;
            uVar93 = uVar93 & ~(long)iVar70;
          }
          else {
                    /* Unresolved local var: uint64_t y@[???] */
            pbVar66 = local_312;
            if ((uVar93 & 0xffffffff) != 0) {
              uVar93 = (uVar93 ^ (long)iVar70) - (long)iVar70 & 0xffffffff;
              do {
                bVar4 = 9 < uVar93;
                pbVar66 = pbVar66 + -1;
                *pbVar66 = (char)uVar93 + (char)(uVar93 / 10) * -10 | 0x30;
                uVar93 = uVar93 / 10;
              } while (bVar4);
            }
            if ((long)local_312 - (long)pbVar66 < 2) {
              pbVar64 = (byte *)0x2;
              if (2 < (long)(local_312 + (1 - (long)pbVar66))) {
                pbVar64 = local_312 + (1 - (long)pbVar66);
              }
              pbVar64 = pbVar66 + (long)(pbVar64 + (-0xc - (long)auStack_31e));
              do {
                pbVar66 = pbVar66 + -1;
                *pbVar66 = 0x30;
                pbVar64 = pbVar64 + -1;
              } while (pbVar64 != (byte *)0x0);
            }
            pbVar64 = pbVar66 + -2;
            *pbVar64 = (byte)uVar53;
            bVar65 = 0x2b;
            if (iVar58 < 0) {
              bVar65 = 0x2d;
            }
            pbVar66[-1] = bVar65;
            uVar93 = (long)local_312 - (long)pbVar64;
            if ((long)(0x7fffffffU - (long)(pbVar61 + (ulong)(iVar82 != 0 || uVar74 != 0) + 1) &
                      0xffffffff) < (long)uVar93) goto LAB_01016008;
          }
          iVar60 = (int)uVar93 + iVar60;
          if (iVar60 <= (int)(uVar73 ^ 0x7fffffff)) {
            iVar60 = iVar60 + uVar73;
            lVar68 = (long)iVar89;
            uVar93 = (ulong)iVar60;
            FUN_010162e4(iVar59,param_2,param_3,0x20,lVar68,uVar93,(long)(int)uVar57);
            if ((*param_3 & 0x20) == 0) {
              FUN_010167d0(pcVar91,uVar78,param_3);
            }
            FUN_010162e4(param_3,0x30,lVar68,uVar93,(long)(int)(uVar57 ^ 0x10000));
            if (((uint)uVar53 & 0xffffffdf) == 0x46) {
              if (puVar85 < puVar86) {
                puVar86 = puVar85;
              }
              puVar75 = puVar86;
              do {
                    /* Unresolved local var: char * s@[???] */
                    /* Unresolved local var: uint64_t y@[???] */
                if ((ulong)*puVar75 == 0) {
                  pbVar64 = abStack_309;
                  if (puVar75 == puVar86) {
LAB_01015c64:
                    local_30a = 0x30;
                    pbVar64 = &local_30a;
                  }
                  else {
LAB_01015c3c:
                    pbVar66 = pbVar64 + -1;
                    if (local_312 < pbVar64 + -1) {
                      pbVar66 = local_312;
                    }
                    lVar90 = (long)pbVar64 - (long)pbVar66;
                    do {
                      pbVar64 = pbVar64 + -1;
                      *pbVar64 = 0x30;
                      lVar90 = lVar90 + -1;
                    } while (lVar90 != 0);
                  }
                }
                else {
                  uVar53 = (ulong)*puVar75;
                  pbVar64 = abStack_309;
                  lVar90 = 8;
                  do {
                    lVar87 = lVar90;
                    bVar1 = 9 < uVar53;
                    pbVar64 = pbVar64 + -1;
                    *pbVar64 = (char)uVar53 + (char)(uVar53 / 10) * -10 | 0x30;
                    uVar53 = uVar53 / 10;
                    lVar90 = lVar87 + -1;
                  } while (bVar1);
                  pbVar64 = local_312 + lVar87;
                  if (puVar75 == puVar86) {
                    if (lVar87 == 9) goto LAB_01015c64;
                  }
                  else if (1 < lVar87 + 1) goto LAB_01015c3c;
                }
                if ((*param_3 & 0x20) == 0) {
                  FUN_010167d0(pbVar64,(long)abStack_309 - (long)pbVar64,param_3);
                }
                puVar75 = puVar75 + 1;
              } while (puVar75 <= puVar85);
              if ((!bVar95 || uVar74 != 0) && ((*param_3 & 0x20) == 0)) {
                FUN_010167d0(".",1,param_3);
              }
              if ((puVar75 < puVar72) && (0 < iVar82)) {
                do {
                    /* Unresolved local var: char * s@[???] */
                    /* Unresolved local var: uint64_t y@[???] */
                  pbVar64 = abStack_309;
                  if ((ulong)*puVar75 == 0) {
LAB_01015d14:
                    pbVar66 = pbVar64 + -1;
                    if (local_312 < pbVar64 + -1) {
                      pbVar66 = local_312;
                    }
                    lVar90 = (long)pbVar64 - (long)pbVar66;
                    do {
                      pbVar64 = pbVar64 + -1;
                      *pbVar64 = 0x30;
                      lVar90 = lVar90 + -1;
                    } while (lVar90 != 0);
                  }
                  else {
                    uVar53 = (ulong)*puVar75;
                    do {
                      bVar95 = 9 < uVar53;
                      pbVar64 = pbVar64 + -1;
                      *pbVar64 = (char)uVar53 + (char)(uVar53 / 10) * -10 | 0x30;
                      uVar53 = uVar53 / 10;
                    } while (bVar95);
                    if (local_312 < pbVar64) goto LAB_01015d14;
                  }
                  if ((*param_3 & 0x20) == 0) {
                    pbVar66 = (byte *)0x9;
                    if (((ulong)pbVar61 & 0xffffffff) < 9) {
                      pbVar66 = pbVar61;
                    }
                    FUN_010167d0(pbVar64,(ulong)pbVar66 & 0xffffffff,param_3);
                  }
                  puVar75 = puVar75 + 1;
                  iVar82 = (int)(pbVar61 + -9);
                } while ((puVar75 < puVar72) &&
                        (iVar59 = (int)pbVar61, pbVar61 = pbVar61 + -9, 9 < iVar59));
              }
              FUN_010162e4(param_3,0x30,(long)(iVar82 + 9),9,0);
            }
            else {
              if (-1 < iVar82) {
                puVar85 = puVar86;
                puVar75 = puVar86 + 1;
                if (bVar1) {
                  puVar75 = puVar72;
                }
                do {
                    /* Unresolved local var: char * s@[???] */
                    /* Unresolved local var: uint64_t y@[???] */
                  if ((ulong)*puVar85 == 0) {
                    local_30a = 0x30;
                    pbVar66 = &local_30a;
                  }
                  else {
                    uVar53 = (ulong)*puVar85;
                    pbVar66 = abStack_309;
                    do {
                      bVar95 = 9 < uVar53;
                      pbVar66 = pbVar66 + -1;
                      *pbVar66 = (char)uVar53 + (char)(uVar53 / 10) * -10 | 0x30;
                      uVar53 = uVar53 / 10;
                    } while (bVar95);
                  }
                  if (puVar85 == puVar86) {
                    if ((*param_3 & 0x20) == 0) {
                      FUN_010167d0(pbVar66,1,param_3);
                    }
                    pbVar66 = pbVar66 + 1;
                    if ((((ulong)pbVar61 & 0xffffffff) != 0 || uVar74 != 0) &&
                       ((*param_3 & 0x20) == 0)) {
                      FUN_010167d0(".",1,param_3);
                    }
                  }
                  else if (local_312 < pbVar66) {
                    lVar90 = (long)pbVar66 - (long)local_312;
                    do {
                      pbVar66 = pbVar66 + -1;
                      *pbVar66 = 0x30;
                      lVar90 = lVar90 + -1;
                    } while (lVar90 != 0);
                  }
                  uVar53 = (long)abStack_309 - (long)pbVar66;
                  if ((*param_3 & 0x20) == 0) {
                    uVar78 = (ulong)pbVar61 & 0xffffffff;
                    if ((long)uVar53 < (long)((ulong)pbVar61 & 0xffffffff)) {
                      uVar78 = uVar53;
                    }
                    FUN_010167d0(pbVar66,uVar78,param_3);
                  }
                  pbVar61 = pbVar61 + -uVar53;
                  iVar82 = (int)pbVar61;
                  if (puVar75 <= puVar85 + 1) break;
                  puVar85 = puVar85 + 1;
                } while (-1 < iVar82);
              }
              FUN_010162e4(param_3,0x30,(long)(iVar82 + 0x12),0x12,0);
              if ((*param_3 & 0x20) == 0) {
                FUN_010167d0(pbVar64,(long)local_312 - (long)pbVar64,param_3);
              }
            }
            FUN_010162e4(param_3,0x20,lVar68,uVar93,(long)(int)(uVar57 ^ 0x2000));
            if (iVar60 < iVar89) {
              uVar93 = uVar71;
            }
            goto LAB_010145cc;
          }
        }
        goto LAB_01016008;
      }
      if (uVar53 == 0x43) {
        if ((arg *)local_328.i == (arg *)0x0) {
          local_329 = 0;
          goto LAB_010159a4;
        }
        local_348[0].i._0_4_ = (int)local_328.i;
        uVar53 = 0xffffffffffffffff;
        local_348[0].i._4_4_ = 0;
        local_328.i = (uintmax_t)local_348;
        goto LAB_01014f34;
      }
    }
    else if (uVar74 < 0x61) {
      if (uVar53 == 0x53) {
        if (((ulong)pbVar61 & 0xffffffff) == 0) {
          FUN_010162e4(param_3,0x20,(long)iVar89,0,(long)(int)uVar57);
          uVar93 = 0;
          goto LAB_01015ee4;
        }
        uVar53 = (ulong)iVar58;
LAB_01014f34:
        piVar94 = (int *)((long)local_328.p + -4);
        uVar93 = 0;
        piVar56 = piVar94;
        while( true ) {
          piVar56 = piVar56 + 1;
          if (*piVar56 == 0) break;
          uVar74 = FUN_010169f0(auStack_34c,(long)*piVar56);
          if ((int)uVar74 < 0) goto LAB_01016018;
          if ((uVar53 - uVar93 < (ulong)uVar74) || (uVar93 = uVar93 + uVar74, uVar53 <= uVar93))
          break;
        }
        iVar82 = 0x4b;
        if (0x7fffffff < uVar93) goto LAB_0101600c;
        FUN_010162e4(param_3,0x20,(long)iVar89,uVar93,(long)(int)uVar57);
        if (uVar93 == 0) {
          uVar93 = 0;
        }
        else {
          uVar53 = 0;
          do {
            piVar94 = piVar94 + 1;
            if (*piVar94 == 0) break;
            lVar68 = FUN_010169f0(auStack_34c,(long)*piVar94);
            uVar53 = uVar53 + lVar68;
            unaff_cr3 = (uVar93 < uVar53) << 2;
            if (uVar93 < uVar53) break;
            if ((*param_3 & 0x20) == 0) {
              FUN_010167d0(auStack_34c,lVar68,param_3);
            }
          } while (uVar53 < uVar93);
        }
LAB_01015ee4:
        iVar59 = (int)uVar93;
        FUN_010162e4(param_3,0x20,(long)iVar89,(long)iVar59,(long)(int)(uVar57 ^ 0x2000));
        uVar93 = (long)iVar59;
        if (iVar59 < iVar89) {
          uVar93 = uVar71;
        }
        goto LAB_010145cc;
      }
      if (uVar53 == 0x58) goto LAB_01014ba8;
    }
    else {
      if (uVar74 == 0x61) goto LAB_01014b3c;
      if (uVar53 == 99) {
        local_329 = local_328.i._7_1_;
LAB_010159a4:
        pcVar67 = "-+   0X0x";
        uVar53 = 0;
        pbVar61 = (byte *)0x1;
        pcVar91 = &local_329;
        goto LAB_010159c0;
      }
      if (uVar53 == 100) goto LAB_01014b10;
    }
LAB_01014d78:
    pcVar67 = "-+   0X0x";
    uVar53 = 0;
    local_404 = uVar57;
  }
  else {
    if (uVar74 < 0x6e) {
      if ((uVar53 - 0x65 & 0xffffffff) < 3) goto LAB_01014b3c;
      if (uVar53 != 0x69) {
        if (uVar53 != 0x6d) goto LAB_01014d78;
        piVar56 = __errno_location();
        pcVar91 = (char *)FUN_01016930((long)*piVar56);
        goto LAB_01014e58;
      }
LAB_01014b10:
      if (-1 < (long)local_328.i) {
        if ((uVar57 & 0x800) == 0) {
          uVar53 = (ulong)uVar57 & 1;
          pcVar67 = "   0X0x";
          if ((uVar57 & 1) == 0) {
            pcVar67 = "-+   0X0x";
          }
        }
        else {
          pcVar67 = "+   0X0x";
          uVar53 = 1;
        }
        goto LAB_01015680;
      }
      local_328.i = -local_328.i;
      pcVar67 = "-+   0X0x";
      uVar53 = 1;
LAB_01015688:
      aVar54.i = local_328.i;
      pcVar91 = (char *)&local_328;
      do {
        bVar95 = (arg *)0x9 < aVar54.i;
        pcVar91 = (char *)((long)pcVar91 - 1);
        *pcVar91 = (char)aVar54.i + (char)(aVar54.i / 10) * -10 | 0x30;
        aVar54.i = aVar54.i / 10;
      } while (bVar95);
      aVar54.i = 1;
    }
    else if (uVar74 < 0x73) {
      if (uVar53 == 0x6e) {
        uVar93 = 0;
        if (uVar73 < 3) {
          if (uVar78 == 0) {
            *(int *)local_328.p = iVar59;
            goto LAB_010145cc;
          }
          if (uVar78 != 1) {
            if (uVar78 != 2) goto LAB_010145cc;
          }
        }
        else {
          if (uVar73 < 6) {
            if (uVar78 == 3) {
              *(short *)local_328.p = (short)lVar84;
            }
            else if (uVar78 == 4) {
              *(char *)local_328.p = (char)lVar84;
            }
            goto LAB_010145cc;
          }
          if (uVar73 != 6) {
            if (uVar78 != 7) goto LAB_010145cc;
          }
        }
        *(long *)local_328.p = (long)iVar59;
        goto LAB_010145cc;
      }
      if (uVar53 == 0x6f) {
        pcVar91 = (char *)&local_328;
        if ((arg *)local_328.i != (arg *)0x0) {
          aVar54.i = local_328.i;
          do {
            bVar65 = (byte)aVar54.i;
            aVar54.i = aVar54.i >> 3;
            pcVar91 = (char *)((long)pcVar91 - 1);
            *pcVar91 = bVar65 & 7 | 0x30;
          } while ((arg *)aVar54.i != (arg *)0x0);
        }
        uVar53 = 0;
        iVar59 = (int)&local_328 + 1 + (int)-(long)pcVar91;
        if ((long)&local_328 + -(long)pcVar91 < (long)iVar58) {
          iVar59 = iVar58;
        }
        if ((uVar57 & 8) == 0) {
          iVar59 = iVar58;
        }
        iVar58 = iVar59;
        pcVar67 = "-+   0X0x";
        aVar54.i = local_328.i;
      }
      else {
        if (uVar53 != 0x70) goto LAB_01014d78;
        uVar57 = uVar57 | 8;
        uVar53 = 0x78;
        iVar59 = 0x10;
        if (0x10 < ((ulong)pbVar61 & 0xffffffff)) {
          iVar59 = iVar58;
        }
        iVar58 = iVar59;
LAB_01014ba8:
        if ((arg *)local_328.i == (arg *)0x0) {
          pcVar67 = "-+   0X0x";
          uVar53 = 0;
          goto LAB_010156b8;
        }
        aVar54.i = local_328.i;
        pcVar91 = (char *)&local_328;
        do {
          uVar93 = aVar54.i & 0xf;
          aVar54.i = aVar54.i >> 4;
          pcVar91 = (char *)((long)pcVar91 - 1);
          *pcVar91 = "0123456789ABCDEF-0X+0X 0X-0x+0x 0x"[uVar93] | (byte)uVar53 & 0x20;
        } while ((arg *)aVar54.i != (arg *)0x0);
        bVar95 = (uVar57 & 8) == 0;
        aVar54.i = 1;
        pcVar67 = "-+   0X0x" + (uVar53 >> 4);
        if (bVar95) {
          pcVar67 = "-+   0X0x";
        }
        uVar53 = 2;
        if (bVar95) {
          uVar53 = 0;
        }
      }
    }
    else {
      if (uVar74 == 0x73) {
        pcVar91 = (char *)local_328;
        if ((arg *)local_328.i == (arg *)0x0) {
          pcVar91 = "(null)";
        }
LAB_01014e58:
        pbVar64 = (byte *)0x7fffffff;
        if (((ulong)pbVar61 & 0xffffffff) < 0x7fffffff) {
          pbVar64 = pbVar61;
        }
        pbVar61 = (byte *)strnlen((c_char *)pcVar91,(ulong)pbVar64 & 0xffffffff);
        if ((iVar58 < 0) && (*(byte *)((long)pcVar91 + (long)pbVar61) != 0)) goto LAB_01016008;
        pcVar67 = "-+   0X0x";
        uVar53 = 0;
        aVar52.i = (long)pcVar91 + (long)pbVar61;
        goto LAB_010159c0;
      }
      if (uVar53 != 0x75) {
        if (uVar53 != 0x78) goto LAB_01014d78;
        goto LAB_01014ba8;
      }
      pcVar67 = "-+   0X0x";
      uVar53 = 0;
LAB_01015680:
                    /* Unresolved local var: uint64_t y@[???] */
      if ((arg *)local_328.i != (arg *)0x0) goto LAB_01015688;
LAB_010156b8:
      aVar54.i = 0;
      pcVar91 = (char *)&local_328;
    }
    if ((bool)(iVar58 < 0 & unaff_cr3 >> 2)) goto LAB_01016008;
    if ((bool)(unaff_cr3 >> 2)) {
      uVar57 = uVar57 & 0xfffeffff;
    }
    local_404 = uVar57;
    if ((arg *)aVar54.i == (arg *)0x0 && iVar58 == 0) {
      pbVar61 = (byte *)0x0;
      pcVar91 = (char *)&local_328;
    }
    else {
      pbVar64 = (byte *)((long)&local_328.i +
                        ((ulong)((arg *)aVar54.i == (arg *)0x0) - (long)pcVar91));
      pbVar61 = (byte *)(long)iVar58;
      if ((long)iVar58 < (long)pbVar64) {
        pbVar61 = pbVar64;
      }
    }
  }
LAB_010159c0:
  lVar90 = aVar52.i - (long)pcVar91;
  lVar68 = (long)(int)pbVar61;
  if ((int)pbVar61 < lVar90) {
    lVar68 = lVar90;
  }
  if ((int)lVar68 <= 0x7fffffff - (int)uVar53) {
    iVar82 = 0x4b;
    iVar59 = (int)(uVar53 + lVar68);
    uVar93 = uVar53 + lVar68;
    if (iVar59 < iVar89) {
      uVar93 = uVar71;
    }
    if ((0x7fffffffU - lVar84 & 0xffffffff) < (uVar93 & 0xffffffff)) goto LAB_0101600c;
    lVar87 = (long)iVar59;
    lVar88 = (long)(int)uVar93;
    FUN_010162e4(param_3,0x20,lVar88,lVar87,(long)(int)local_404);
    if ((*param_3 & 0x20) == 0) {
      FUN_010167d0(pcVar67,uVar53,param_3);
    }
    FUN_010162e4(param_3,0x30,lVar88,lVar87,(long)(int)(local_404 ^ 0x10000));
    FUN_010162e4(param_3,0x30,(long)(int)lVar68,(long)(int)lVar90,0);
    if ((*param_3 & 0x20) == 0) {
      FUN_010167d0(pcVar91,lVar90,param_3);
    }
    FUN_010162e4(param_3,0x20,lVar88,lVar87,(long)(int)(local_404 ^ 0x2000));
    goto LAB_010145cc;
  }
LAB_01016008:
  iVar82 = 0x4b;
  goto LAB_0101600c;
LAB_01015ffc:
  param_7[uVar53 & 0xffffffff] = (uint)bVar65;
  goto LAB_010145c8;
  while( true ) {
    pop_arg(param_6,*pwVar92,param_5);
    lVar84 = lVar84 + -1;
    uVar93 = uVar93 + 1;
    lVar68 = lVar68 + 1;
    if (lVar84 == 0) break;
LAB_010160e8:
    param_6 = param_6 + 1;
    pwVar92 = pwVar92 + 1;
    if (*pwVar92 == L'\0') {
      iVar59 = 1;
      if (9 < uVar93) goto LAB_0101601c;
      lVar84 = 9 - lVar68;
      param_7 = param_7 + lVar68;
      goto LAB_01016148;
    }
  }
  iVar59 = 1;
  goto LAB_0101601c;
LAB_0101615c:
  iVar82 = 0x16;
LAB_0101600c:
  piVar56 = __errno_location();
  *piVar56 = iVar82;
LAB_01016018:
  iVar59 = -1;
  goto LAB_0101601c;
  while (lVar84 = lVar84 + -1, lVar84 != 0) {
LAB_01016148:
    param_7 = param_7 + 1;
    if (*param_7 != L'\0') goto LAB_0101615c;
  }
LAB_0101601c:
  return (long)iVar59;
}

