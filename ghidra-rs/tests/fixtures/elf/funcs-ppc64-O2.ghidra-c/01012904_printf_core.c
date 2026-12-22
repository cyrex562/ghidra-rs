
wchar_t printf_core(FILE *f,char *fmt,va_list *ap,arg *nl_arg,int *nl_type)

{
  bool bVar1;
  uint *puVar2;
  bool bVar3;
  bool bVar4;
  float fVar5;
  float fVar6;
  float fVar7;
  float fVar8;
  uint uVar9;
  undefined1 auVar10 [32];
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
  undefined1 auVar23 [16];
  undefined1 auVar24 [16];
  undefined1 auVar25 [16];
  undefined1 auVar26 [16];
  f64 fVar27;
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
  undefined1 auVar51 [16];
  undefined1 auVar52 [16];
  undefined1 auVar53 [16];
  undefined1 auVar54 [16];
  bool bVar55;
  arg aVar56;
  ulong uVar57;
  uint uVar60;
  arg str;
  arg aVar58;
  int iVar61;
  int iVar62;
  int *piVar59;
  byte *pbVar63;
  va_list pcVar64;
  byte *pbVar65;
  byte *pbVar66;
  byte bVar67;
  byte *pbVar68;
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
  long lVar82;
  int iVar83;
  long in_r12;
  ulong uVar84;
  long lVar85;
  wchar_t wVar86;
  long lVar87;
  uint *puVar88;
  uint *puVar89;
  long lVar90;
  int iVar92;
  long lVar91;
  char *pcVar93;
  long lVar94;
  long lVar95;
  wchar_t *pwVar96;
  ulong uVar97;
  int *piVar98;
  bool bVar99;
  byte unaff_cr3;
  undefined1 in_vs0 [16];
  undefined1 auVar100 [16];
  undefined1 auVar101 [16];
  int iVar102;
  double in_vs1;
  double in_f2;
  undefined8 in_vs2;
  undefined8 in_vs25;
  undefined8 in_vs26;
  undefined8 in_vs27;
  undefined8 in_vs28;
  double dVar103;
  undefined1 auVar104 [16];
  undefined8 in_vs30;
  anon_union_8_2_43a57ca4 __u;
  undefined8 in_vs31;
  undefined1 in_vs34 [16];
  undefined1 auVar105 [16];
  undefined1 auVar106 [16];
  undefined1 auVar107 [16];
  undefined4 uVar108;
  undefined4 uVar109;
  undefined4 uVar110;
  undefined4 uVar111;
  undefined4 uVar112;
  undefined4 uVar113;
  undefined4 uVar114;
  undefined4 uVar115;
  undefined4 auStack_12f0 [928];
  uint uStack_404;
  undefined1 auStack_34c [4];
  arg aaStack_348 [3];
  undefined1 uStack_329;
  arg aStack_328;
  undefined1 auStack_31e [11];
  byte bStack_313;
  byte abStack_312 [8];
  byte bStack_30a;
  byte abStack_309 [13];
  uint uStack_2fc;
  uint auStack_2f8 [136];
  
                    /* Unresolved local var: arg arg@[???]
                       Unresolved local var: char[24] buf@[???]
                       Unresolved local var: wchar_t[2] wc@[???]
                       Unresolved local var: char[4] mb@[???]
                       Unresolved local var: char * s@[???]
                       Unresolved local var: uint32_t l10n@[???]
                       Unresolved local var: wchar_t cnt@[???]
                       Unresolved local var: wchar_t l@[???]
                       Unresolved local var: char * z@[???]
                       Unresolved local var: wchar_t argpos@[???]
                       Unresolved local var: uint32_t fl@[???]
                       Unresolved local var: wchar_t w@[???]
                       Unresolved local var: wchar_t p@[???]
                       Unresolved local var: wchar_t xp@[???]
                       Unresolved local var: uint32_t st@[???]
                       Unresolved local var: uint32_t ps@[???]
                       Unresolved local var: wchar_t pl@[???]
                       Unresolved local var: wchar_t t@[???]
                       Unresolved local var: char * prefix@[???]
                       Unresolved local var: wchar_t * ws@[???]
                       Unresolved local var: size_t i@[???]
                       Unresolved local var: char * a@[???] */
  bVar3 = f == (FILE *)0x0;
  lVar85 = 0;
  auVar104 = (undefined1  [16])0x0;
  lVar95 = in_r12 + -0x12688;
  fVar5 = *(float *)(in_r12 + -0x12690);
  uVar112 = *(undefined4 *)(in_r12 + -0x12704);
  uVar113 = *(undefined4 *)(in_r12 + -0x12700);
  uVar114 = *(undefined4 *)(in_r12 + -0x126fc);
  uVar115 = *(undefined4 *)(in_r12 + -0x126f8);
  uVar108 = *(undefined4 *)(in_r12 + -0x126f4);
  uVar109 = *(undefined4 *)(in_r12 + -0x126f0);
  uVar110 = *(undefined4 *)(in_r12 + -0x126ec);
  uVar111 = *(undefined4 *)(in_r12 + -0x126e8);
  fVar6 = *(float *)(in_r12 + -0x1268c);
  fVar7 = *(float *)(in_r12 + -0x12694);
  fVar8 = *(float *)(in_r12 + -0x12698);
  bVar55 = false;
LAB_01012b28:
  uVar97 = 0;
LAB_01012b2c:
  str.p = fmt;
  if (0x7fffffff - (int)lVar85 < (int)uVar97) goto LAB_01014568;
  bVar67 = *(byte *)str.p;
  lVar85 = uVar97 + lVar85;
  wVar86 = (wchar_t)lVar85;
  if (bVar67 != 0) {
    aVar56.i = str.i;
    while (fmt = (char *)aVar56, bVar67 != 0) {
      if (bVar67 == 0x25) {
        pbVar66 = (byte *)((long)aVar56.p + -1);
        goto LAB_01012b7c;
      }
      bVar67 = *(byte *)((long)aVar56.p + 1);
      aVar56.i = aVar56.i + 1;
    }
    goto LAB_01012ba4;
  }
  if (!bVar3) {
    return wVar86;
  }
  if (!bVar55) {
    return L'\0';
  }
  lVar85 = 9;
  uVar97 = 1;
  lVar95 = 0;
  pwVar96 = nl_type;
  while( true ) {
    nl_arg = nl_arg + 1;
    pwVar96 = pwVar96 + 1;
    if (*pwVar96 == L'\0') break;
    pop_arg(nl_arg,*pwVar96,ap);
    lVar85 = lVar85 + -1;
    uVar97 = uVar97 + 1;
    lVar95 = lVar95 + 1;
    if (lVar85 == 0) {
      return L'\x01';
    }
  }
  if (9 < uVar97) {
    return L'\x01';
  }
  lVar85 = 9 - lVar95;
  piVar59 = nl_type + lVar95;
  while (piVar59 = piVar59 + 1, *piVar59 == 0) {
    lVar85 = lVar85 + -1;
    if (lVar85 == 0) {
      return L'\x01';
    }
  }
LAB_010146bc:
  iVar102 = 0x16;
LAB_0101456c:
  piVar59 = __errno_location();
  *piVar59 = iVar102;
  return L'\xffffffff';
  while( true ) {
    aVar56.i = aVar56.i + 1;
    fmt = (char *)((long)pbVar66 + 3);
    pbVar66 = pbVar66 + 2;
    if (*fmt != 0x25) break;
LAB_01012b7c:
    if (pbVar66[2] != 0x25) break;
  }
LAB_01012ba4:
  uVar97 = aVar56.i - str.i;
  if ((long)(0x7fffffffU - lVar85 & 0xffffffff) < (long)uVar97) goto LAB_01014568;
  if ((!bVar3) && ((f->flags & 0x20) == 0)) {
    FUN_01014d30(str.i,(long)(int)uVar97,f);
  }
  if ((uVar97 & 0xffffffff) != 0) goto LAB_01012b2c;
  uVar57 = 0xffffffffffffffff;
  pbVar66 = (byte *)((long)fmt + 1);
  uVar97 = (ulong)*pbVar66;
  uVar71 = uVar97 - 0x30;
  if (((uVar71 & 0xffffffff) < 10) && (*(byte *)((long)fmt + 2) == 0x24)) {
    pbVar66 = (byte *)((long)fmt + 3);
    uVar97 = (ulong)*pbVar66;
    bVar55 = true;
    uVar57 = uVar71;
  }
  uVar74 = 0;
  if ((uVar97 - 0x20 & 0xffffffff) < 0x20) {
    uVar73 = (uint)(uVar97 - 0x20);
    while (uVar73 = 1 << (uVar73 & 0x3f), (uVar73 & 0x12889) != 0) {
      pbVar66 = pbVar66 + 1;
      uVar97 = (ulong)*pbVar66;
      uVar74 = uVar73 | uVar74;
      if (0x1f < (uVar97 - 0x20 & 0xffffffff)) break;
      uVar73 = (uint)(uVar97 - 0x20);
    }
  }
  if (uVar97 == 0x2a) {
    pbVar63 = pbVar66 + 1;
    uVar97 = (ulong)*pbVar63 - 0x30;
    if (((uVar97 & 0xffffffff) < 10) && (pbVar66[2] == 0x24)) {
      if (bVar3) {
        uVar71 = 0;
        *(undefined4 *)((long)nl_type + (uVar97 * 4 & 0x3fffffffc)) = 10;
      }
      else {
        uVar71 = (ulong)*(uint *)((long)&nl_arg->i + (uVar97 * 8 & 0x7fffffff8) + 4);
      }
      pbVar63 = pbVar66 + 3;
      bVar55 = true;
    }
    else {
      if (bVar55) goto LAB_010146bc;
      if (bVar3) {
        uVar71 = 0;
        bVar55 = false;
        pbVar66 = pbVar63;
        goto LAB_01012d7c;
      }
      pcVar64 = *ap;
      *ap = pcVar64 + 8;
      uVar71 = (ulong)*(uint *)(pcVar64 + 4);
      bVar55 = false;
    }
    pbVar66 = pbVar63;
    if ((int)uVar71 < 0) {
      uVar74 = uVar74 | 0x2000;
      uVar71 = -uVar71;
    }
  }
  else {
    uVar97 = uVar97 - 0x30;
    uVar71 = 0;
    if ((uVar97 & 0xffffffff) < 10) {
      do {
        while (0xccccccc < (uVar71 & 0xffffffff)) {
          pbVar66 = pbVar66 + 1;
          uVar71 = 0xffffffffffffffff;
          uVar97 = (ulong)*pbVar66 - 0x30;
          if (9 < (uVar97 & 0xffffffff)) goto LAB_01014568;
        }
        uVar78 = uVar71 * 10;
        uVar71 = uVar78 + uVar97;
        bVar99 = ((uVar78 ^ 0x7fffffff) & 0xffffffff) < (uVar97 & 0xffffffff);
        if (bVar99) {
          uVar71 = 0xffffffffffffffff;
        }
        pbVar66 = pbVar66 + 1;
        uVar97 = (ulong)*pbVar66 - 0x30;
      } while ((uVar97 & 0xffffffff) < 10);
      if (bVar99) goto LAB_01014568;
    }
  }
LAB_01012d7c:
  if (*pbVar66 == 0x2e) {
    pbVar68 = pbVar66 + 1;
    if ((ulong)*pbVar68 == 0x2a) {
      pbVar68 = pbVar66 + 2;
      uVar97 = (ulong)*pbVar68 - 0x30;
      if (((uVar97 & 0xffffffff) < 10) && (pbVar66[3] == 0x24)) {
        if (bVar3) {
          pbVar63 = (byte *)0x0;
          *(undefined4 *)((long)nl_type + (uVar97 * 4 & 0x3fffffffc)) = 10;
        }
        else {
          pbVar63 = (byte *)(ulong)*(uint *)((long)&nl_arg->i + (uVar97 * 8 & 0x7fffffff8) + 4);
        }
        pbVar68 = pbVar66 + 4;
      }
      else {
        if (bVar55) goto LAB_010146bc;
        if (bVar3) {
          pbVar63 = (byte *)0x0;
        }
        else {
          pcVar64 = *ap;
          *ap = pcVar64 + 8;
          pbVar63 = (byte *)(ulong)*(uint *)(pcVar64 + 4);
        }
      }
      unaff_cr3 = (-1 < (int)pbVar63) << 2;
      pbVar66 = pbVar68;
    }
    else {
      uVar97 = (ulong)*pbVar68 - 0x30;
      pbVar63 = (byte *)0x0;
      unaff_cr3 = ((unaff_cr3 >> 2 & 1) == (unaff_cr3 >> 2 & 1)) << 2;
      if ((uVar97 & 0xffffffff) < 10) {
        pbVar63 = (byte *)0x0;
        do {
          uVar76 = (long)pbVar63 * 10;
          uVar78 = (ulong)pbVar63 & 0xffffffff;
          pbVar66 = pbVar68 + 1;
          pbVar68 = pbVar68 + 1;
          pbVar63 = (byte *)(uVar76 + uVar97);
          if (((uVar76 ^ 0x7fffffff) & 0xffffffff) < (uVar97 & 0xffffffff)) {
            pbVar63 = (byte *)0xffffffffffffffff;
          }
          if (0xccccccc < uVar78) {
            pbVar63 = (byte *)0xffffffffffffffff;
          }
          uVar97 = (ulong)*pbVar66 - 0x30;
        } while ((uVar97 & 0xffffffff) < 10);
      }
      pbVar66 = pbVar68;
    }
  }
  else {
    unaff_cr3 = (unaff_cr3 >> 2 & 1 ^ unaff_cr3 >> 2 & 1) << 2;
    pbVar63 = (byte *)0xffffffffffffffff;
  }
  iVar61 = (int)pbVar63;
  uVar97 = 0;
  pbVar66 = pbVar66 + -1;
  do {
    pbVar68 = pbVar66;
    uVar78 = uVar97;
    pbVar66 = pbVar68 + 1;
    iVar102 = 0x16;
    if (((ulong)*pbVar66 - 0x7b & 0xff) < 0xc6) goto LAB_0101456c;
    bVar67 = *(byte *)(lVar95 + uVar78 * 0x3a + (ulong)*pbVar66 + 5);
    uVar97 = (ulong)bVar67;
  } while ((uVar97 - 1 & 0xff) < 8);
  fmt = (char *)((long)pbVar68 + 2);
  if (uVar97 == 0x1b) {
    if (-1 < (int)uVar57) goto LAB_0101456c;
    uVar97 = 0;
    if (bVar3) goto LAB_01012b2c;
  }
  else {
    if (uVar97 == 0) goto LAB_0101456c;
    if ((int)uVar57 < 0) {
      if (bVar3) {
        return L'\0';
      }
      pop_arg(&aStack_328,(uint)bVar67,ap);
    }
    else {
      if (bVar3) goto LAB_0101455c;
      aStack_328.i = (uintmax_t)&((arg *)nl_arg[uVar57 & 0xffffffff].i)->i;
    }
  }
  if ((f->flags & 0x20) != 0) {
    return L'\xffffffff';
  }
  bVar67 = *pbVar66;
  uVar73 = (uint)uVar78;
  uStack_404 = uVar74 & 0xfffeffff;
  uVar57 = (ulong)bVar67;
  if ((bVar67 & 0xf) == 3 && uVar73 != 0) {
    uVar57 = (ulong)bVar67 & 0xd3;
  }
  uVar60 = uStack_404;
  if ((uVar74 & 0x2000) == 0) {
    uVar60 = uVar74;
  }
  uVar74 = (uint)uVar57;
  iVar92 = (int)uVar71;
  aVar56.i = (uintmax_t)&aStack_328;
  iVar102 = iVar61;
  if (uVar74 < 0x65) {
    if (uVar74 < 0x53) {
      if (((uVar57 - 0x45 & 0xffffffff) < 3) || (uVar57 == 0x41)) {
LAB_0101309c:
        bVar99 = iVar61 < 0;
        if ((bool)(bVar99 & unaff_cr3 >> 2)) goto LAB_01014568;
        pbVar66 = (byte *)0x0;
        uStack_2fc = 0;
        if ((long)aStack_328.i < 0) {
          auVar107._0_8_ = aStack_328.i;
          auVar107._8_8_ = in_vs31;
          auVar106._0_8_ = aStack_328.i;
          auVar106._8_8_ = in_vs31;
          xsnegdpOp(auVar107,auVar106);
          pcVar93 = (char *)(in_r12 + -0x12655);
LAB_0101317c:
          uVar78 = 1;
          bVar1 = false;
        }
        else {
          if ((uVar60 & 0x800) != 0) {
            pcVar93 = (char *)(in_r12 + -0x12652);
            goto LAB_0101317c;
          }
          uVar78 = (ulong)uVar60 & 1;
          bVar1 = (uVar60 & 1) == 0;
          pcVar93 = (char *)(in_r12 + -0x1264f);
          if ((uVar60 & 1) == 0) {
            pcVar93 = (char *)(in_r12 + -0x12654);
          }
        }
        if (((arg *)aStack_328.i == (arg *)0x7ff0000000000000) ||
           (0x7ff0000000000000 < (aStack_328.i & 0x7fffffffffffffff))) {
          uVar97 = uVar78 + 3;
          FUN_01014844(f,0x20,(long)iVar92,uVar97,(long)(int)uStack_404);
          uVar74 = f->flags;
          if ((uVar74 & 0x20) == 0) {
            FUN_01014d30(pcVar93,uVar78,f);
            uVar74 = f->flags;
          }
          if ((uVar74 & 0x20) == 0) {
            lVar87 = in_r12 + -0x12686;
            if ((uVar57 & 0x20) == 0) {
              lVar87 = in_r12 + -0x12682;
            }
            FUN_01014d30(lVar87,3,f);
          }
          FUN_01014844(f,0x20,(long)iVar92,uVar97,(long)(int)(uVar60 ^ 0x2000));
          if (uVar97 < (uVar71 & 0xffffffff)) {
            uVar97 = uVar71;
          }
          goto LAB_01012b2c;
        }
        fVar27 = frexp((f64)aStack_328.f,(c_int *)&uStack_2fc);
        iVar102 = SUB84(fVar27,0);
        auVar48._0_8_ = 2;
        auVar48._8_8_ = in_vs30;
        xscvsxddpOp(auVar48,in_vs0);
        auVar105._0_8_ = fVar27;
        auVar105._8_8_ = in_vs1;
        xsmuldpOp(auVar105,in_vs0,in_vs0);
        dVar103 = auVar104._0_8_;
        auVar100._8_8_ = in_vs0._8_8_;
        uVar73 = (uint)uVar78;
        if (in_vs0._0_8_ == dVar103) {
          if ((uVar57 | 0x20) == 0x61) goto LAB_01013300;
          if (bVar99) {
            pbVar63 = (byte *)0x6;
          }
          uVar97 = (ulong)uStack_2fc;
        }
        else {
          uVar97 = (ulong)uStack_2fc;
          uStack_2fc = uStack_2fc - 1;
          if ((uVar57 | 0x20) == 0x61) {
LAB_01013300:
            lVar87 = 9;
            if ((uVar57 & 0x20) == 0) {
              lVar87 = 0;
            }
            if (((ulong)pbVar63 & 0xffffffff) < 0xc) {
              auVar107 = ZEXT416(8);
              in_vs34 = auVar107 | auVar107 << 0x20 | auVar107 << 0x40 | auVar107 << 0x60;
              auVar17._0_8_ = fVar27;
              auVar17._8_8_ = in_vs1;
              auVar51._0_8_ = 2;
              auVar51._8_8_ = in_vs30;
              xscvsxddpOp(auVar51,auVar17);
              auVar36._0_8_ = in_f2;
              auVar36._8_8_ = in_vs2;
              xvcvsxwdpOp(in_vs34,auVar36);
              lVar82 = (0xbU - (long)pbVar63 & 0xffffffff) + 1;
              auVar18._0_8_ = fVar27;
              auVar18._8_8_ = in_vs1;
              auVar19._0_8_ = fVar27;
              auVar19._8_8_ = in_vs1;
              auVar37._0_8_ = in_f2;
              auVar37._8_8_ = in_vs2;
              xsmuldpOp(auVar37,auVar18,auVar19);
              do {
                auVar38._0_8_ = in_f2;
                auVar38._8_8_ = in_vs2;
                auVar45._0_8_ = 0x10;
                auVar45._8_8_ = in_vs27;
                xscvsxddpOp(auVar45,auVar38);
                auVar20._0_8_ = fVar27;
                auVar20._8_8_ = in_vs1;
                auVar21._0_8_ = fVar27;
                auVar21._8_8_ = in_vs1;
                auVar39._0_8_ = in_f2;
                auVar39._8_8_ = in_vs2;
                xsmuldpOp(auVar20,auVar39,auVar21);
                lVar82 = lVar82 + -1;
              } while (lVar82 != 0);
              if (pcVar93[lVar87] == '-') {
                xsnegdpOp(in_vs0,in_vs0);
                auVar22._0_8_ = fVar27;
                auVar22._8_8_ = in_vs1;
                xssubdpOp(in_vs0,auVar22,in_vs0);
                in_vs0._8_8_ = auVar100._8_8_ + in_vs1;
                xsnegdpOp(in_vs0,in_vs0);
              }
              else {
                in_vs0._8_8_ = auVar100._8_8_ + in_vs1;
                auVar26._0_8_ = fVar27;
                auVar26._8_8_ = in_vs1;
                xssubdpOp(in_vs0,auVar26,in_vs0);
              }
            }
            if (uStack_2fc == 0) {
              bStack_313 = 0x30;
              pbVar66 = &bStack_313;
            }
            else {
              uVar97 = (ulong)((uStack_2fc ^ (int)uStack_2fc >> 0x1f) - ((int)uStack_2fc >> 0x1f));
              pbVar66 = abStack_312;
              do {
                bVar99 = 9 < uVar97;
                pbVar66 = pbVar66 + -1;
                *pbVar66 = (char)uVar97 + (char)(uVar97 / 10) * -10 | 0x30;
                uVar97 = uVar97 / 10;
              } while (bVar99);
            }
            pbVar63 = pbVar66 + -2;
            *pbVar63 = (char)uVar57 + 0xf;
            bVar67 = 0x2b;
            if ((int)uStack_2fc < 0) {
              bVar67 = 0x2d;
            }
            pbVar66[-1] = bVar67;
            pbVar66 = abStack_312;
            do {
              auVar23._0_8_ = fVar27;
              auVar23._8_8_ = in_vs1;
              xscvdpsxwsOp(in_vs0,auVar23);
              auVar24._0_8_ = fVar27;
              auVar24._8_8_ = in_vs1;
              auVar46._0_8_ = 0x10;
              auVar46._8_8_ = in_vs27;
              xscvsxddpOp(auVar46,auVar24);
              in_f2 = (double)(long)iVar102;
              auVar40._0_8_ = in_f2;
              auVar40._8_8_ = in_vs2;
              auVar41._0_8_ = in_f2;
              auVar41._8_8_ = in_vs2;
              xscvsxddpOp(auVar40,auVar41);
              pbVar68 = pbVar66 + 1;
              *pbVar66 = *(byte *)(lVar95 + iVar102 + 0x23) | (byte)(uVar57 & 0x20);
              auVar42._0_8_ = in_f2;
              auVar42._8_8_ = in_vs2;
              xssubdpOp(in_vs0,auVar42,in_vs0);
              auVar25._0_8_ = fVar27;
              auVar25._8_8_ = in_vs1;
              xsmuldpOp(auVar25,in_vs0,in_vs0);
              bVar99 = in_vs0._0_8_ != dVar103;
              if (((long)pbVar68 - (long)abStack_312 == 1) &&
                 (bVar99 || (0 < iVar61 || (uVar60 >> 3 & 1) != 0))) {
                pbVar68 = pbVar66 + 2;
                pbVar66[1] = 0x2e;
              }
              pbVar66 = pbVar68;
            } while (bVar99);
            lVar82 = (long)abStack_312 - (long)pbVar63;
            if ((long)iVar61 <= (long)(0x7ffffffd - (lVar82 + (uVar78 | 2)))) {
              lVar90 = (long)pbVar68 - (long)abStack_312;
              iVar83 = (int)lVar82;
              lVar94 = (long)iVar92;
              iVar70 = (iVar83 - (int)abStack_312) + (int)pbVar68;
              if (lVar90 + -2 < (long)iVar61 && iVar61 != 0) {
                iVar70 = iVar61 + iVar83 + 2;
              }
              iVar61 = iVar70 + (uVar73 | 2);
              uVar97 = (ulong)iVar61;
              FUN_01014844(iVar102,in_f2,f,0x20,lVar94,uVar97,(long)(int)uVar60);
              if ((f->flags & 0x20) == 0) {
                FUN_01014d30(pcVar93 + lVar87,uVar78 | 2,f);
              }
              FUN_01014844(f,0x30,lVar94,uVar97,(long)(int)(uVar60 ^ 0x10000));
              if ((f->flags & 0x20) == 0) {
                FUN_01014d30(abStack_312,lVar90,f);
              }
              FUN_01014844(f,0x30,(long)(iVar70 - ((int)lVar90 + iVar83)),0,0);
              if ((f->flags & 0x20) == 0) {
                FUN_01014d30(pbVar63,lVar82,f);
              }
              FUN_01014844(f,0x20,lVar94,uVar97,(long)(int)(uVar60 ^ 0x2000));
              if (iVar61 < iVar92) {
                uVar97 = uVar71;
              }
              goto LAB_01012b2c;
            }
            goto LAB_01014568;
          }
          auVar47._0_8_ = (double)fVar5;
          auVar47._8_8_ = in_vs28;
          xsmuldpOp(in_vs0,auVar47,in_vs0);
          uVar97 = uVar97 - 0x1d;
          if (bVar99) {
            pbVar63 = (byte *)0x6;
          }
          uStack_2fc = (uint)uVar97;
        }
        uVar74 = uVar74 | 0x20;
        lVar87 = 0x120;
        if ((int)uVar97 < 0) {
          lVar87 = 0;
        }
        puVar88 = (uint *)((long)auStack_2f8 + lVar87);
        pbVar68 = abStack_309 + lVar87 + 0xd;
        do {
          pbVar65 = pbVar68;
          auVar11._0_8_ = fVar27;
          auVar11._8_8_ = in_vs1;
          xscvdpuxwsOp(in_vs0,auVar11);
          in_f2 = (double)((ulong)fVar27 & 0xffffffff);
          *(int *)(pbVar65 + 4) = iVar102;
          auVar12._0_8_ = fVar27;
          auVar12._8_8_ = in_vs1;
          auVar44._0_8_ = 1000000000;
          auVar44._8_8_ = in_vs26;
          xscvsxddpOp(auVar44,auVar12);
          auVar28._0_8_ = in_f2;
          auVar28._8_8_ = in_vs2;
          auVar29._0_8_ = in_f2;
          auVar29._8_8_ = in_vs2;
          xscvuxddpOp(auVar28,auVar29);
          auVar30._0_8_ = in_f2;
          auVar30._8_8_ = in_vs2;
          xssubdpOp(in_vs0,auVar30,in_vs0);
          auVar13._0_8_ = fVar27;
          auVar13._8_8_ = in_vs1;
          xsmuldpOp(auVar13,in_vs0,in_vs0);
          pbVar68 = pbVar65 + 4;
        } while (in_vs0._0_8_ != dVar103);
        puVar75 = (uint *)(pbVar65 + 8);
        puVar89 = puVar88;
        if (0 < (int)uVar97) {
          do {
            uVar76 = 0x1d;
            if ((uVar97 & 0xffffffff) < 0x1d) {
              uVar76 = uVar97;
            }
            if (puVar89 <= puVar75 + -1) {
              uVar97 = 0;
              puVar72 = puVar75;
              do {
                puVar2 = puVar72 + -1;
                uVar79 = ((ulong)*puVar2 << (uVar76 & 0x7f)) + uVar97;
                uVar97 = uVar79 / 1000000000;
                *puVar2 = (int)uVar79 + (uint)uVar97 * -1000000000;
                puVar81 = puVar72 + -2;
                puVar72 = puVar2;
              } while (puVar89 <= puVar81);
              if (999999999 < uVar79) {
                puVar89 = puVar89 + -1;
                *puVar89 = (uint)uVar97;
              }
            }
            puVar72 = puVar75;
            do {
              puVar75 = puVar72;
              if (puVar75 <= puVar89) break;
              puVar72 = puVar75 + -1;
            } while (puVar75[-1] == 0);
            uVar97 = uStack_2fc - uVar76;
            uStack_2fc = (uint)uVar97;
          } while (0 < (int)uStack_2fc);
        }
        if ((int)uVar97 < 0) {
          do {
            uVar76 = 9;
            if ((-uVar97 & 0xffffffff) < 9) {
              uVar76 = -uVar97;
            }
            if (puVar89 < puVar75) {
              uVar77 = (uint)uVar76;
              uVar80 = 0;
              puVar72 = puVar89 + -1;
              do {
                puVar2 = puVar72 + 1;
                uVar9 = *puVar2;
                puVar81 = puVar72 + 2;
                *puVar2 = (uVar9 >> (uVar77 & 0x3f)) + uVar80;
                uVar80 = (uVar9 & ~(-1 << (uVar77 & 0x3f))) * (1000000000U >> (uVar77 & 0x3f));
                puVar72 = puVar2;
              } while (puVar81 < puVar75);
              lVar82 = 0;
              if (*puVar89 == 0) {
                lVar82 = 4;
              }
              if (uVar80 != 0) {
                *puVar75 = uVar80;
                puVar75 = puVar75 + 1;
              }
            }
            else {
              lVar82 = 0;
              if (*puVar89 == 0) {
                lVar82 = 4;
              }
            }
            puVar89 = (uint *)((long)puVar89 + lVar82);
            puVar72 = puVar89;
            if (uVar74 == 0x66) {
              puVar72 = puVar88;
            }
            if ((long)(((ulong)(pbVar63 + 0x19) & 0xffffffff) / 9 + 1) <
                (long)puVar75 - (long)puVar72 >> 2) {
              puVar75 = puVar72 + ((ulong)(pbVar63 + 0x19) & 0xffffffff) / 9 + 1;
            }
            uVar97 = uStack_2fc + uVar76;
            uStack_2fc = (uint)uVar97;
          } while ((int)uStack_2fc < 0);
        }
        uVar97 = 0;
        if (puVar89 < puVar75) {
          uVar97 = (ulong)((long)puVar88 - (long)puVar89) >> 2;
          uVar97 = uVar97 + (uVar97 & 0x1fffffff) * 8;
          if (9 < *puVar89) {
            uVar77 = 10;
            do {
              uVar77 = uVar77 * 10;
              uVar97 = uVar97 + 1;
            } while (uVar77 <= *puVar89);
          }
        }
        bVar99 = (int)pbVar63 != 0;
        uVar76 = uVar97;
        if ((uVar57 | 0x20) == 0x66) {
          uVar76 = 0;
        }
        pbVar68 = pbVar63 + (-(ulong)(uVar74 == 0x67 && bVar99) - uVar76);
        if ((long)(int)pbVar68 <
            ((long)puVar75 - (long)puVar88 >> 2) + ((long)puVar75 - (long)puVar88) * 2 + -9) {
          iVar61 = (int)(pbVar68 + 0x2400);
          uVar76 = (long)(iVar61 / 9 + (iVar61 >> 0x1f)) - ((long)iVar61 * 0x38e38e39 >> 0x3f);
          lVar82 = (long)(pbVar68 + 0x2400) - (uVar76 + (uVar76 & 0x1fffffff) * 8);
          uVar79 = 10;
          if ((int)lVar82 < 8) {
            auVar53._0_4_ = uVar112;
            auVar53._4_4_ = uVar113;
            auVar53._8_4_ = uVar114;
            auVar53._12_4_ = uVar115;
            auVar54._0_4_ = uVar112;
            auVar54._4_4_ = uVar113;
            auVar54._8_4_ = uVar114;
            auVar54._12_4_ = uVar115;
            auVar100._0_8_ = 7U - lVar82 & 0xffffffff;
            uVar79 = (0xbU - lVar82 & 0xfffffffc) - 4;
            lVar82 = ((uVar79 & 0xffffffff) >> 2) + 1;
            xxspltwOp(auVar100,in_vs34);
            auVar107 = auVar53 | auVar54;
            do {
              auVar106 = auVar107;
              auVar107 = ZEXT416(10);
              auVar107 = altv207_31(auVar106,auVar107 | auVar107 << 0x20 | auVar107 << 0x40 |
                                             auVar107 << 0x60);
              lVar82 = lVar82 + -1;
            } while (lVar82 != 0);
            auVar101._0_8_ = uVar79 & 0xffffffff;
            auVar101._8_8_ = auVar100._8_8_;
            xxspltwOp(auVar101,auVar101);
            auVar52._0_4_ = uVar108;
            auVar52._4_4_ = uVar109;
            auVar52._8_4_ = uVar110;
            auVar52._12_4_ = uVar111;
            auVar105 = vectorCompareGreaterThanUnsignedWord(auVar101 | auVar52,in_vs34);
            xxselOp(auVar107,auVar106,auVar105);
            xxpermdiOp(auVar105,auVar105,auVar107);
            auVar106 = altv207_31(auVar105,auVar107);
            xxspltwOp(auVar106,auVar107);
            in_vs34 = altv207_31(auVar106,auVar107);
            auVar10._0_16_ = in_vs34;
            auVar10._16_16_ = in_vs34;
            in_vs0 = auVar10._12_16_;
            uVar79 = (ulong)in_vs34._0_4_;
          }
          lVar82 = (long)(int)uVar76;
          uVar77 = puVar88[lVar82 + -0x3ff];
          puVar72 = puVar88 + lVar82 + -0x3ff;
          uVar84 = uVar77 / uVar79;
          iVar61 = (int)uVar79;
          uVar76 = (ulong)uVar77 - (long)(int)uVar84 * (long)iVar61;
          iVar83 = (int)uVar76;
          if (iVar83 != 0 || puVar88 + lVar82 + -0x3fe != puVar75) {
            auVar49._0_8_ = 2;
            auVar49._8_8_ = in_vs30;
            xscvsxddpOp(auVar49,in_vs0);
            auVar43._0_8_ = (double)fVar6;
            auVar43._8_8_ = in_vs25;
            xsdivdpOp(in_vs0,auVar43,in_vs0);
            if (((uVar84 & 1) != 0) ||
               (((iVar61 == 1000000000 && (puVar89 < puVar72)) &&
                ((puVar88[lVar82 + -0x400] & 1) != 0)))) {
              auVar14._0_8_ = fVar27;
              auVar14._8_8_ = in_vs1;
              auVar50._0_8_ = 2;
              auVar50._8_8_ = in_vs30;
              xscvsxddpOp(auVar50,auVar14);
              in_vs0._8_8_ = in_vs0._8_8_ + in_vs1;
            }
            auVar107 = ZEXT416(1);
            in_vs34 = auVar107 | auVar107 << 0x20 | auVar107 << 0x40 | auVar107 << 0x60;
            auVar31._0_8_ = in_f2;
            auVar31._8_8_ = in_vs2;
            xvcvsxwdpOp(in_vs34,auVar31);
            if (iVar83 != (int)(uVar79 >> 1) || puVar88 + lVar82 + -0x3fe != puVar75) {
              in_f2 = (double)fVar7;
            }
            dVar103 = (double)fVar8;
            if (uVar79 >> 1 <= (uVar76 & 0xffffffff)) {
              dVar103 = in_f2;
            }
            iVar102 = SUB84(dVar103,0);
            if ((!bVar1) && (*pcVar93 == '-')) {
              in_f2 = -NAN;
              auVar32._0_8_ = 0xffffffffffffffff;
              auVar32._8_8_ = in_vs2;
              auVar33._0_8_ = 0xffffffffffffffff;
              auVar33._8_8_ = in_vs2;
              xscvsxddpOp(auVar32,auVar33);
              auVar34._0_8_ = 0xffffffffffffffff;
              auVar34._8_8_ = in_vs2;
              xsmuldpOp(in_vs0,auVar34,in_vs0);
              auVar15._0_8_ = dVar103;
              auVar15._8_8_ = in_vs1;
              auVar16._0_8_ = dVar103;
              auVar16._8_8_ = in_vs1;
              auVar35._0_8_ = 0xffffffffffffffff;
              auVar35._8_8_ = in_vs2;
              xsmuldpOp(auVar15,auVar35,auVar16);
            }
            in_vs1 = in_vs0._8_8_ + in_vs1;
            puVar88[lVar82 + -0x3ff] = uVar77 - iVar83;
            if (dVar103 != in_vs0._0_8_) {
              uVar77 = (uVar77 - iVar83) + iVar61;
              puVar88[lVar82 + -0x3ff] = uVar77;
              if (999999999 < uVar77) {
                puVar69 = (undefined4 *)((long)auStack_12f0 + lVar87 + lVar82 * 4);
                do {
                  puVar69[-1] = 0;
                  puVar72 = puVar69 + -2;
                  if (puVar72 < puVar89) {
                    puVar89 = puVar89 + -1;
                    *puVar89 = 0;
                  }
                  iVar61 = puVar69[-2];
                  puVar69[-2] = iVar61 + 1U;
                  puVar69 = puVar69 + -1;
                } while (999999999 < iVar61 + 1U);
              }
              uVar97 = (ulong)((long)puVar88 - (long)puVar89) >> 2;
              uVar97 = uVar97 + (uVar97 & 0x1fffffff) * 8;
              if (9 < *puVar89) {
                uVar77 = 10;
                do {
                  uVar77 = uVar77 * 10;
                  uVar97 = uVar97 + 1;
                } while (uVar77 <= *puVar89);
              }
            }
          }
          if (puVar72 + 1 < puVar75) {
            puVar75 = puVar72 + 1;
          }
        }
        do {
          puVar72 = puVar75;
          bVar1 = puVar89 < puVar72;
          unaff_cr3 = bVar1 << 2;
          if (!bVar1) break;
          puVar75 = puVar72 + -1;
        } while (puVar72[-1] == 0);
        iVar61 = (int)uVar97;
        if (uVar74 != 0x67) {
          uVar74 = uVar60 & 8;
        }
        else {
          pbVar68 = (byte *)0x1;
          if (bVar99) {
            pbVar68 = pbVar63;
          }
          bVar99 = iVar61 < (int)pbVar68;
          uVar57 = ((ulong)(bVar99 && -5 < iVar61) | 0xfffffffe) + uVar57;
          uVar76 = 0xffffffffffffffff;
          if (bVar99 && -5 < iVar61) {
            uVar76 = ~uVar97;
          }
          pbVar63 = pbVar68 + uVar76;
          uVar74 = uVar60 & 8;
          if ((uVar60 & 8) == 0) {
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
            iVar83 = (int)pbVar63;
            lVar87 = ((long)puVar72 - (long)puVar88 >> 2) + ((long)puVar72 - (long)puVar88) * 2;
            if ((uVar57 & 0xffffffdf) != 0x46) {
              lVar87 = iVar61 + lVar87;
            }
            uVar76 = (lVar87 - uVar76) - 9;
            pbVar68 = (byte *)(uVar76 & ~((long)uVar76 >> 0x3f));
            pbVar63 = (byte *)(long)iVar83;
            if ((long)pbVar68 < (long)iVar83) {
              pbVar63 = pbVar68;
            }
            uVar74 = 0;
          }
        }
        iVar83 = (int)pbVar63;
        bVar99 = ((ulong)pbVar63 & 0xffffffff) == 0;
        iVar70 = 0x7ffffffd;
        if (bVar99 && uVar74 == 0) {
          iVar70 = 0x7ffffffe;
        }
        if (iVar83 <= iVar70) {
          iVar70 = iVar61 >> 0x1f;
          iVar62 = (int)(pbVar63 + (ulong)(iVar83 != 0 || uVar74 != 0) + 1);
          if ((uVar57 & 0xffffffdf) == 0x46) {
            if (0x7fffffff - iVar62 < iVar61) goto LAB_01014568;
            uVar97 = uVar97 & ~(long)iVar70;
          }
          else {
            pbVar68 = abStack_312;
            if ((uVar97 & 0xffffffff) != 0) {
              uVar97 = (uVar97 ^ (long)iVar70) - (long)iVar70 & 0xffffffff;
              do {
                bVar4 = 9 < uVar97;
                pbVar68 = pbVar68 + -1;
                *pbVar68 = (char)uVar97 + (char)(uVar97 / 10) * -10 | 0x30;
                uVar97 = uVar97 / 10;
              } while (bVar4);
            }
            if ((long)abStack_312 - (long)pbVar68 < 2) {
              pbVar66 = (byte *)0x2;
              if (2 < (long)(abStack_312 + (1 - (long)pbVar68))) {
                pbVar66 = abStack_312 + (1 - (long)pbVar68);
              }
              pbVar66 = pbVar68 + (long)(pbVar66 + (-0xc - (long)auStack_31e));
              do {
                pbVar68 = pbVar68 + -1;
                *pbVar68 = 0x30;
                pbVar66 = pbVar66 + -1;
              } while (pbVar66 != (byte *)0x0);
            }
            pbVar66 = pbVar68 + -2;
            *pbVar66 = (byte)uVar57;
            bVar67 = 0x2b;
            if (iVar61 < 0) {
              bVar67 = 0x2d;
            }
            pbVar68[-1] = bVar67;
            uVar97 = (long)abStack_312 - (long)pbVar66;
            if ((long)(0x7fffffffU - (long)(pbVar63 + (ulong)(iVar83 != 0 || uVar74 != 0) + 1) &
                      0xffffffff) < (long)uVar97) goto LAB_01014568;
          }
          iVar62 = (int)uVar97 + iVar62;
          if (iVar62 <= (int)(uVar73 ^ 0x7fffffff)) {
            iVar62 = iVar62 + uVar73;
            lVar87 = (long)iVar92;
            uVar97 = (ulong)iVar62;
            FUN_01014844(iVar102,in_f2,f,0x20,lVar87,uVar97,(long)(int)uVar60);
            if ((f->flags & 0x20) == 0) {
              FUN_01014d30(pcVar93,uVar78,f);
            }
            FUN_01014844(f,0x30,lVar87,uVar97,(long)(int)(uVar60 ^ 0x10000));
            if (((uint)uVar57 & 0xffffffdf) == 0x46) {
              if (puVar88 < puVar89) {
                puVar89 = puVar88;
              }
              puVar75 = puVar89;
              do {
                if ((ulong)*puVar75 == 0) {
                  pbVar66 = abStack_309;
                  if (puVar75 == puVar89) {
LAB_010141c4:
                    bStack_30a = 0x30;
                    pbVar66 = &bStack_30a;
                  }
                  else {
LAB_0101419c:
                    pbVar68 = pbVar66 + -1;
                    if (abStack_312 < pbVar66 + -1) {
                      pbVar68 = abStack_312;
                    }
                    lVar82 = (long)pbVar66 - (long)pbVar68;
                    do {
                      pbVar66 = pbVar66 + -1;
                      *pbVar66 = 0x30;
                      lVar82 = lVar82 + -1;
                    } while (lVar82 != 0);
                  }
                }
                else {
                  uVar57 = (ulong)*puVar75;
                  pbVar66 = abStack_309;
                  lVar82 = 8;
                  do {
                    lVar94 = lVar82;
                    bVar1 = 9 < uVar57;
                    pbVar66 = pbVar66 + -1;
                    *pbVar66 = (char)uVar57 + (char)(uVar57 / 10) * -10 | 0x30;
                    uVar57 = uVar57 / 10;
                    lVar82 = lVar94 + -1;
                  } while (bVar1);
                  pbVar66 = abStack_312 + lVar94;
                  if (puVar75 == puVar89) {
                    if (lVar94 == 9) goto LAB_010141c4;
                  }
                  else if (1 < lVar94 + 1) goto LAB_0101419c;
                }
                if ((f->flags & 0x20) == 0) {
                  FUN_01014d30(pbVar66,(long)abStack_309 - (long)pbVar66,f);
                }
                puVar75 = puVar75 + 1;
              } while (puVar75 <= puVar88);
              if ((!bVar99 || uVar74 != 0) && ((f->flags & 0x20) == 0)) {
                FUN_01014d30(lVar95,1,f);
              }
              if ((puVar75 < puVar72) && (0 < iVar83)) {
                do {
                  pbVar66 = abStack_309;
                  if ((ulong)*puVar75 == 0) {
LAB_01014274:
                    pbVar68 = pbVar66 + -1;
                    if (abStack_312 < pbVar66 + -1) {
                      pbVar68 = abStack_312;
                    }
                    lVar82 = (long)pbVar66 - (long)pbVar68;
                    do {
                      pbVar66 = pbVar66 + -1;
                      *pbVar66 = 0x30;
                      lVar82 = lVar82 + -1;
                    } while (lVar82 != 0);
                  }
                  else {
                    uVar57 = (ulong)*puVar75;
                    do {
                      bVar99 = 9 < uVar57;
                      pbVar66 = pbVar66 + -1;
                      *pbVar66 = (char)uVar57 + (char)(uVar57 / 10) * -10 | 0x30;
                      uVar57 = uVar57 / 10;
                    } while (bVar99);
                    if (abStack_312 < pbVar66) goto LAB_01014274;
                  }
                  if ((f->flags & 0x20) == 0) {
                    pbVar68 = (byte *)0x9;
                    if (((ulong)pbVar63 & 0xffffffff) < 9) {
                      pbVar68 = pbVar63;
                    }
                    FUN_01014d30(pbVar66,(ulong)pbVar68 & 0xffffffff,f);
                  }
                  puVar75 = puVar75 + 1;
                  iVar83 = (int)(pbVar63 + -9);
                } while ((puVar75 < puVar72) &&
                        (iVar61 = (int)pbVar63, pbVar63 = pbVar63 + -9, 9 < iVar61));
              }
              FUN_01014844(f,0x30,(long)(iVar83 + 9),9,0);
            }
            else {
              if (-1 < iVar83) {
                puVar88 = puVar89;
                puVar75 = puVar89 + 1;
                if (bVar1) {
                  puVar75 = puVar72;
                }
                do {
                  if ((ulong)*puVar88 == 0) {
                    bStack_30a = 0x30;
                    pbVar68 = &bStack_30a;
                  }
                  else {
                    uVar57 = (ulong)*puVar88;
                    pbVar68 = abStack_309;
                    do {
                      bVar99 = 9 < uVar57;
                      pbVar68 = pbVar68 + -1;
                      *pbVar68 = (char)uVar57 + (char)(uVar57 / 10) * -10 | 0x30;
                      uVar57 = uVar57 / 10;
                    } while (bVar99);
                  }
                  if (puVar88 == puVar89) {
                    if ((f->flags & 0x20) == 0) {
                      FUN_01014d30(pbVar68,1,f);
                    }
                    pbVar68 = pbVar68 + 1;
                    if ((((ulong)pbVar63 & 0xffffffff) != 0 || uVar74 != 0) &&
                       ((f->flags & 0x20) == 0)) {
                      FUN_01014d30(lVar95,1,f);
                    }
                  }
                  else if (abStack_312 < pbVar68) {
                    lVar82 = (long)pbVar68 - (long)abStack_312;
                    do {
                      pbVar68 = pbVar68 + -1;
                      *pbVar68 = 0x30;
                      lVar82 = lVar82 + -1;
                    } while (lVar82 != 0);
                  }
                  uVar57 = (long)abStack_309 - (long)pbVar68;
                  if ((f->flags & 0x20) == 0) {
                    uVar78 = (ulong)pbVar63 & 0xffffffff;
                    if ((long)uVar57 < (long)((ulong)pbVar63 & 0xffffffff)) {
                      uVar78 = uVar57;
                    }
                    FUN_01014d30(pbVar68,uVar78,f);
                  }
                  pbVar63 = pbVar63 + -uVar57;
                  iVar83 = (int)pbVar63;
                  if (puVar75 <= puVar88 + 1) break;
                  puVar88 = puVar88 + 1;
                } while (-1 < iVar83);
              }
              FUN_01014844(f,0x30,(long)(iVar83 + 0x12),0x12,0);
              if ((f->flags & 0x20) == 0) {
                FUN_01014d30(pbVar66,(long)abStack_312 - (long)pbVar66,f);
              }
            }
            FUN_01014844(f,0x20,lVar87,uVar97,(long)(int)(uVar60 ^ 0x2000));
            if (iVar62 < iVar92) {
              uVar97 = uVar71;
            }
            goto LAB_01012b2c;
          }
        }
        goto LAB_01014568;
      }
      if (uVar57 == 0x43) {
        if ((arg *)aStack_328.i == (arg *)0x0) {
          uStack_329 = 0;
          goto LAB_01013f04;
        }
        aaStack_348[0].i._0_4_ = (int)aStack_328.i;
        uVar57 = 0xffffffffffffffff;
        aaStack_348[0].i._4_4_ = 0;
        aStack_328.i = (uintmax_t)aaStack_348;
        goto LAB_01013494;
      }
    }
    else if (uVar74 < 0x61) {
      if (uVar57 == 0x53) {
        if (((ulong)pbVar63 & 0xffffffff) == 0) {
          FUN_01014844(f,0x20,(long)iVar92,0,(long)(int)uVar60);
          uVar97 = 0;
          goto LAB_01014444;
        }
        uVar57 = (ulong)iVar61;
LAB_01013494:
        piVar98 = (int *)((long)aStack_328.p + -4);
        uVar97 = 0;
        piVar59 = piVar98;
        while( true ) {
          piVar59 = piVar59 + 1;
          if (*piVar59 == 0) break;
          uVar74 = FUN_01014f50(auStack_34c,(long)*piVar59);
          if ((int)uVar74 < 0) {
            return L'\xffffffff';
          }
          if ((uVar57 - uVar97 < (ulong)uVar74) || (uVar97 = uVar97 + uVar74, uVar57 <= uVar97))
          break;
        }
        iVar102 = 0x4b;
        if (0x7fffffff < uVar97) goto LAB_0101456c;
        FUN_01014844(f,0x20,(long)iVar92,uVar97,(long)(int)uVar60);
        if (uVar97 == 0) {
          uVar97 = 0;
        }
        else {
          uVar57 = 0;
          do {
            piVar98 = piVar98 + 1;
            if (*piVar98 == 0) break;
            lVar87 = FUN_01014f50(auStack_34c,(long)*piVar98);
            uVar57 = uVar57 + lVar87;
            unaff_cr3 = (uVar97 < uVar57) << 2;
            if (uVar97 < uVar57) break;
            if ((f->flags & 0x20) == 0) {
              FUN_01014d30(auStack_34c,lVar87,f);
            }
          } while (uVar57 < uVar97);
        }
LAB_01014444:
        iVar61 = (int)uVar97;
        FUN_01014844(f,0x20,(long)iVar92,(long)iVar61,(long)(int)(uVar60 ^ 0x2000));
        uVar97 = (long)iVar61;
        if (iVar61 < iVar92) {
          uVar97 = uVar71;
        }
        goto LAB_01012b2c;
      }
      if (uVar57 == 0x58) goto LAB_01013108;
    }
    else {
      if (uVar74 == 0x61) goto LAB_0101309c;
      if (uVar57 == 99) {
        uStack_329 = aStack_328.i._7_1_;
LAB_01013f04:
        lVar87 = in_r12 + -0x1266f;
        uVar57 = 0;
        pbVar63 = (byte *)0x1;
        str.i = (uintmax_t)&uStack_329;
        goto LAB_01013f20;
      }
      if (uVar57 == 100) goto LAB_01013070;
    }
LAB_010132d8:
    lVar87 = in_r12 + -0x1266f;
    uVar57 = 0;
    uStack_404 = uVar60;
  }
  else {
    if (uVar74 < 0x6e) {
      if ((uVar57 - 0x65 & 0xffffffff) < 3) goto LAB_0101309c;
      if (uVar57 != 0x69) {
        if (uVar57 != 0x6d) goto LAB_010132d8;
        piVar59 = __errno_location();
        str.i = FUN_01014e90((long)*piVar59);
        goto LAB_010133b8;
      }
LAB_01013070:
      if (-1 < (long)aStack_328.i) {
        if ((uVar60 & 0x800) == 0) {
          uVar57 = (ulong)uVar60 & 1;
          lVar87 = in_r12 + -0x1266d;
          if ((uVar60 & 1) == 0) {
            lVar87 = in_r12 + -0x1266f;
          }
        }
        else {
          uVar57 = 1;
          lVar87 = in_r12 + -0x1266e;
        }
        goto LAB_01013be0;
      }
      aStack_328.i = -aStack_328.i;
      lVar87 = in_r12 + -0x1266f;
      uVar57 = 1;
LAB_01013be8:
      aVar58.i = aStack_328.i;
      str.i = (uintmax_t)&aStack_328;
      do {
        bVar99 = (arg *)0x9 < aVar58.i;
        str.i = str.i - 1;
        *(byte *)str.p = (char)aVar58.i + (char)(aVar58.i / 10) * -10 | 0x30;
        aVar58.i = aVar58.i / 10;
      } while (bVar99);
      aVar58.i = 1;
    }
    else if (uVar74 < 0x73) {
      if (uVar57 == 0x6e) {
        uVar97 = 0;
        if (uVar73 < 3) {
          if (uVar78 == 0) {
            *(wchar_t *)aStack_328.p = wVar86;
            goto LAB_01012b2c;
          }
          if (uVar78 != 1) {
            if (uVar78 != 2) goto LAB_01012b2c;
          }
        }
        else {
          if (uVar73 < 6) {
            if (uVar78 == 3) {
              *(short *)aStack_328.p = (short)lVar85;
            }
            else if (uVar78 == 4) {
              *(char *)aStack_328.p = (char)lVar85;
            }
            goto LAB_01012b2c;
          }
          if (uVar73 != 6) {
            if (uVar78 != 7) goto LAB_01012b2c;
          }
        }
        *(long *)aStack_328.p = (long)wVar86;
        goto LAB_01012b2c;
      }
      if (uVar57 == 0x6f) {
        str.i = (uintmax_t)&aStack_328;
        if ((arg *)aStack_328.i != (arg *)0x0) {
          aVar58.i = aStack_328.i;
          do {
            bVar67 = (byte)aVar58.i;
            aVar58.i = aVar58.i >> 3;
            str.i = str.i - 1;
            *(byte *)str.p = bVar67 & 7 | 0x30;
          } while ((arg *)aVar58.i != (arg *)0x0);
        }
        lVar87 = in_r12 + -0x1266f;
        uVar57 = 0;
        iVar102 = (int)&aStack_328 + 1 + (int)-str.i;
        if ((long)((long)&aStack_328 + -str.i) < (long)iVar61) {
          iVar102 = iVar61;
        }
        aVar58.i = aStack_328.i;
        if ((uVar60 & 8) == 0) {
          iVar102 = iVar61;
        }
      }
      else {
        if (uVar57 != 0x70) goto LAB_010132d8;
        uVar60 = uVar60 | 8;
        uVar57 = 0x78;
        iVar102 = 0x10;
        if (0x10 < ((ulong)pbVar63 & 0xffffffff)) {
          iVar102 = iVar61;
        }
LAB_01013108:
        if ((arg *)aStack_328.i == (arg *)0x0) {
          lVar87 = in_r12 + -0x1266f;
          uVar57 = 0;
          iVar61 = iVar102;
          goto LAB_01013c18;
        }
        aVar58.i = aStack_328.i;
        str.i = (uintmax_t)&aStack_328;
        do {
          uVar97 = aVar58.i & 0xf;
          aVar58.i = aVar58.i >> 4;
          str.i = str.i - 1;
          *(byte *)str.p = *(byte *)(lVar95 + uVar97 + 0x23) | (byte)uVar57 & 0x20;
        } while ((arg *)aVar58.i != (arg *)0x0);
        bVar99 = (uVar60 & 8) == 0;
        aVar58.i = 1;
        lVar87 = lVar95 + (uVar57 >> 4) + 0x19;
        if (bVar99) {
          lVar87 = in_r12 + -0x1266f;
        }
        uVar57 = 2;
        if (bVar99) {
          uVar57 = 0;
        }
      }
    }
    else {
      if (uVar74 == 0x73) {
        str.i = aStack_328.i;
        if ((arg *)aStack_328.i == (arg *)0x0) {
          str.i = in_r12 - 0x12676;
        }
LAB_010133b8:
        pbVar66 = (byte *)0x7fffffff;
        if (((ulong)pbVar63 & 0xffffffff) < 0x7fffffff) {
          pbVar66 = pbVar63;
        }
        pbVar63 = (byte *)strnlen(str.p,(ulong)pbVar66 & 0xffffffff);
        if ((iVar61 < 0) && (*(byte *)((long)str.p + (long)pbVar63) != 0)) goto LAB_01014568;
        lVar87 = in_r12 + -0x1266f;
        uVar57 = 0;
        aVar56.i = (long)str.p + (long)pbVar63;
        goto LAB_01013f20;
      }
      if (uVar57 != 0x75) {
        if (uVar57 != 0x78) goto LAB_010132d8;
        goto LAB_01013108;
      }
      uVar57 = 0;
      lVar87 = in_r12 + -0x1266f;
LAB_01013be0:
      if ((arg *)aStack_328.i != (arg *)0x0) goto LAB_01013be8;
LAB_01013c18:
      aVar58.i = 0;
      str.i = (uintmax_t)&aStack_328;
      iVar102 = iVar61;
    }
    if ((bool)(iVar102 < 0 & unaff_cr3 >> 2)) goto LAB_01014568;
    if ((bool)(unaff_cr3 >> 2)) {
      uVar60 = uVar60 & 0xfffeffff;
    }
    uStack_404 = uVar60;
    if ((arg *)aVar58.i == (arg *)0x0 && iVar102 == 0) {
      pbVar63 = (byte *)0x0;
      str.i = (uintmax_t)&aStack_328;
    }
    else {
      pbVar66 = (byte *)((long)&aStack_328.i +
                        ((ulong)((arg *)aVar58.i == (arg *)0x0) - (long)str.p));
      pbVar63 = (byte *)(long)iVar102;
      if ((long)iVar102 < (long)pbVar66) {
        pbVar63 = pbVar66;
      }
    }
  }
LAB_01013f20:
  lVar94 = aVar56.i - str.i;
  lVar82 = (long)(int)pbVar63;
  if ((int)pbVar63 < lVar94) {
    lVar82 = lVar94;
  }
  if ((int)lVar82 <= 0x7fffffff - (int)uVar57) {
    iVar102 = 0x4b;
    iVar61 = (int)(uVar57 + lVar82);
    uVar97 = uVar57 + lVar82;
    if (iVar61 < iVar92) {
      uVar97 = uVar71;
    }
    if ((0x7fffffffU - lVar85 & 0xffffffff) < (uVar97 & 0xffffffff)) goto LAB_0101456c;
    lVar90 = (long)iVar61;
    lVar91 = (long)(int)uVar97;
    FUN_01014844(f,0x20,lVar91,lVar90,(long)(int)uStack_404);
    if ((f->flags & 0x20) == 0) {
      FUN_01014d30(lVar87,uVar57,f);
    }
    FUN_01014844(f,0x30,lVar91,lVar90,(long)(int)(uStack_404 ^ 0x10000));
    FUN_01014844(f,0x30,(long)(int)lVar82,(long)(int)lVar94,0);
    if ((f->flags & 0x20) == 0) {
      FUN_01014d30(str.i,lVar94,f);
    }
    FUN_01014844(f,0x20,lVar91,lVar90,(long)(int)(uStack_404 ^ 0x2000));
    goto LAB_01012b2c;
  }
LAB_01014568:
  iVar102 = 0x4b;
  goto LAB_0101456c;
LAB_0101455c:
  nl_type[uVar57 & 0xffffffff] = (uint)bVar67;
  goto LAB_01012b28;
}

