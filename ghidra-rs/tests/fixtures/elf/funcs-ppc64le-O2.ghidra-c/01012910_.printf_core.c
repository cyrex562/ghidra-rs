
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

wchar_t _printf_core(FILE *f,char *fmt,va_list *ap,arg *nl_arg,int *nl_type)

{
  bool bVar1;
  uint *puVar2;
  bool bVar3;
  bool bVar4;
  uint uVar5;
  undefined1 auVar6 [16];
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
  undefined1 auVar23 [16];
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
  undefined1 auVar51 [16];
  undefined1 auVar52 [16];
  undefined1 auVar53 [16];
  undefined1 auVar54 [16];
  undefined1 auVar55 [16];
  f64 fVar56;
  undefined1 auVar57 [16];
  undefined1 auVar58 [16];
  undefined1 auVar59 [16];
  undefined1 auVar60 [16];
  undefined1 auVar61 [16];
  undefined1 auVar62 [16];
  undefined1 auVar63 [16];
  undefined1 auVar64 [16];
  undefined1 auVar65 [16];
  undefined1 auVar66 [16];
  undefined1 auVar67 [16];
  undefined1 auVar68 [16];
  undefined1 auVar69 [16];
  undefined1 auVar70 [16];
  undefined1 auVar71 [16];
  undefined1 auVar72 [16];
  undefined1 auVar73 [16];
  undefined1 auVar74 [16];
  undefined1 auVar75 [16];
  undefined1 auVar76 [16];
  undefined1 auVar77 [16];
  undefined1 auVar78 [16];
  undefined1 auVar79 [16];
  undefined1 auVar80 [16];
  undefined1 auVar81 [16];
  undefined1 auVar82 [16];
  undefined1 auVar83 [16];
  undefined1 auVar84 [16];
  bool bVar85;
  wchar_t fl;
  int iVar86;
  wchar_t wVar87;
  arg aVar88;
  ulong uVar89;
  arg aVar90;
  int *piVar91;
  byte bVar92;
  byte *pbVar93;
  uint *puVar94;
  byte *pbVar95;
  byte *pbVar96;
  byte *pbVar97;
  uchar *puVar98;
  long lVar99;
  undefined4 *puVar100;
  uint uVar101;
  uint uVar102;
  ulong uVar103;
  uint *puVar104;
  int iVar105;
  uint uVar106;
  uint *puVar107;
  ulong uVar108;
  size_t sVar109;
  uint uVar110;
  ulong uVar111;
  int iVar112;
  uint *puVar113;
  long lVar114;
  ulong uVar115;
  long lVar116;
  uint *puVar117;
  wchar_t *pwVar118;
  int iVar119;
  size_t sVar120;
  arg str;
  size_t sVar121;
  wchar_t wVar122;
  ulong uVar123;
  wchar_t *pwVar124;
  bool bVar125;
  byte unaff_cr3;
  double in_vs0;
  undefined4 in_f0;
  undefined4 in_register_0000400c;
  double in_vs1;
  undefined4 uVar126;
  undefined8 in_vs2;
  double in_f2;
  double dVar127;
  double dVar128;
  undefined8 in_vs25;
  double dVar129;
  undefined8 in_vs26;
  undefined8 in_vs27;
  undefined8 in_vs28;
  double dVar130;
  undefined1 auVar131 [16];
  double dVar132;
  undefined8 in_vs30;
  undefined8 in_vs31;
  anon_union_8_2_43a57ca4 __u;
  undefined1 in_vs34 [16];
  undefined1 in_vs35 [16];
  undefined1 auVar133 [16];
  undefined1 auVar134 [16];
  undefined8 uVar135;
  undefined8 uVar136;
  undefined8 uVar137;
  undefined8 uVar138;
  undefined4 auStack_12f0 [928];
  wchar_t local_404;
  uchar auStack_34c [4];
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
  
                    /* local function entry for global function printf_core at {@address 01012908}
                        */
  bVar3 = f == (FILE *)0x0;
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
  lVar116 = 0;
  auVar131 = (undefined1  [16])0x0;
  dVar130 = (double)_DAT_00ff827c;
  dVar129 = (double)_DAT_00ff8280;
  dVar128 = (double)_DAT_00ff8274;
  dVar127 = (double)_DAT_00ff8278;
  bVar85 = false;
  uVar135 = _DAT_00ff8230;
  uVar136 = _DAT_00ff8228;
  uVar137 = _DAT_00ff8220;
  uVar138 = _DAT_00ff8218;
LAB_01012b2c:
  uVar123 = 0;
LAB_01012b30:
  str.p = fmt;
  if (0x7fffffff - (int)lVar116 < (int)uVar123) goto LAB_01014568;
  bVar92 = *(byte *)str.p;
  lVar116 = uVar123 + lVar116;
  wVar87 = (wchar_t)lVar116;
  if (bVar92 != 0) {
    aVar88.i = str.i;
    while (fmt = (char *)aVar88, bVar92 != 0) {
      if (bVar92 == 0x25) {
        pbVar96 = (byte *)((long)aVar88.p + -1);
        goto LAB_01012b80;
      }
      bVar92 = *(byte *)((long)aVar88.p + 1);
      aVar88.i = aVar88.i + 1;
    }
    goto LAB_01012ba8;
  }
  if (!bVar3) {
    return wVar87;
  }
  if (!bVar85) {
    return L'\0';
  }
  lVar116 = 9;
  uVar123 = 1;
  lVar99 = 0;
  pwVar118 = nl_type;
  while( true ) {
    nl_arg = nl_arg + 1;
    pwVar118 = pwVar118 + 1;
    if (*pwVar118 == L'\0') break;
    pop_arg(nl_arg,*pwVar118,ap);
    lVar116 = lVar116 + -1;
    uVar123 = uVar123 + 1;
    lVar99 = lVar99 + 1;
    if (lVar116 == 0) {
      return L'\x01';
    }
  }
  if (9 < uVar123) {
    return L'\x01';
  }
  lVar116 = 9 - lVar99;
  piVar91 = nl_type + lVar99;
  while (piVar91 = piVar91 + 1, *piVar91 == 0) {
    lVar116 = lVar116 + -1;
    if (lVar116 == 0) {
      return L'\x01';
    }
  }
LAB_010146bc:
  iVar119 = 0x16;
LAB_0101456c:
  piVar91 = __errno_location();
  *piVar91 = iVar119;
  return L'\xffffffff';
  while( true ) {
    aVar88.i = aVar88.i + 1;
    fmt = (char *)((long)pbVar96 + 3);
    pbVar96 = pbVar96 + 2;
    if (*fmt != 0x25) break;
LAB_01012b80:
    if (pbVar96[2] != 0x25) break;
  }
LAB_01012ba8:
  uVar123 = aVar88.i - str.i;
  if ((long)(0x7fffffffU - lVar116 & 0xffffffff) < (long)uVar123) goto LAB_01014568;
  if ((!bVar3) && ((f->flags & 0x20) == 0)) {
    ___fwritex(str.p,(long)(int)uVar123,f);
  }
  if ((uVar123 & 0xffffffff) != 0) goto LAB_01012b30;
  uVar89 = 0xffffffffffffffff;
  pbVar96 = (byte *)((long)fmt + 1);
  uVar123 = (ulong)*pbVar96;
  uVar103 = uVar123 - 0x30;
  if (((uVar103 & 0xffffffff) < 10) && (*(byte *)((long)fmt + 2) == 0x24)) {
    pbVar96 = (byte *)((long)fmt + 3);
    uVar123 = (ulong)*pbVar96;
    bVar85 = true;
    uVar89 = uVar103;
  }
  wVar122 = L'\0';
  if ((uVar123 - 0x20 & 0xffffffff) < 0x20) {
    uVar101 = (uint)(uVar123 - 0x20);
    while (uVar101 = 1 << (uVar101 & 0x3f), (uVar101 & 0x12889) != 0) {
      pbVar96 = pbVar96 + 1;
      uVar123 = (ulong)*pbVar96;
      wVar122 = uVar101 | wVar122;
      if (0x1f < (uVar123 - 0x20 & 0xffffffff)) break;
      uVar101 = (uint)(uVar123 - 0x20);
    }
  }
  if (uVar123 == 0x2a) {
    pbVar93 = pbVar96 + 1;
    uVar123 = (ulong)*pbVar93 - 0x30;
    if (((uVar123 & 0xffffffff) < 10) && (pbVar96[2] == 0x24)) {
      if (bVar3) {
        uVar103 = 0;
        *(undefined4 *)((long)nl_type + (uVar123 * 4 & 0x3fffffffc)) = 10;
      }
      else {
        uVar103 = (ulong)*(uint *)((long)&nl_arg->i + (uVar123 * 8 & 0x7fffffff8));
      }
      pbVar93 = pbVar96 + 3;
      bVar85 = true;
    }
    else {
      if (bVar85) goto LAB_010146bc;
      if (bVar3) {
        uVar103 = 0;
        bVar85 = false;
        pbVar96 = pbVar93;
        goto LAB_01012d7c;
      }
      puVar94 = (uint *)*ap;
      *ap = (va_list)(puVar94 + 2);
      uVar103 = (ulong)*puVar94;
      bVar85 = false;
    }
    pbVar96 = pbVar93;
    if ((int)uVar103 < 0) {
      wVar122 = wVar122 | 0x2000;
      uVar103 = -uVar103;
    }
  }
  else {
                    /* Unresolved local var: wchar_t i@[???] */
    uVar123 = uVar123 - 0x30;
    uVar103 = 0;
    if ((uVar123 & 0xffffffff) < 10) {
      do {
        while (0xccccccc < (uVar103 & 0xffffffff)) {
          pbVar96 = pbVar96 + 1;
          uVar103 = 0xffffffffffffffff;
          uVar123 = (ulong)*pbVar96 - 0x30;
          if (9 < (uVar123 & 0xffffffff)) goto LAB_01014568;
        }
        uVar108 = uVar103 * 10;
        uVar103 = uVar108 + uVar123;
        bVar125 = ((uVar108 ^ 0x7fffffff) & 0xffffffff) < (uVar123 & 0xffffffff);
        if (bVar125) {
          uVar103 = 0xffffffffffffffff;
        }
        pbVar96 = pbVar96 + 1;
        uVar123 = (ulong)*pbVar96 - 0x30;
      } while ((uVar123 & 0xffffffff) < 10);
      if (bVar125) goto LAB_01014568;
    }
  }
LAB_01012d7c:
  if (*pbVar96 == 0x2e) {
    pbVar97 = pbVar96 + 1;
    if ((ulong)*pbVar97 == 0x2a) {
      pbVar97 = pbVar96 + 2;
      uVar123 = (ulong)*pbVar97 - 0x30;
      if (((uVar123 & 0xffffffff) < 10) && (pbVar96[3] == 0x24)) {
        if (bVar3) {
          pbVar93 = (byte *)0x0;
          *(undefined4 *)((long)nl_type + (uVar123 * 4 & 0x3fffffffc)) = 10;
        }
        else {
          pbVar93 = (byte *)(ulong)*(uint *)((long)&nl_arg->i + (uVar123 * 8 & 0x7fffffff8));
        }
        pbVar97 = pbVar96 + 4;
      }
      else {
        if (bVar85) goto LAB_010146bc;
        if (bVar3) {
          pbVar93 = (byte *)0x0;
        }
        else {
          puVar94 = (uint *)*ap;
          *ap = (va_list)(puVar94 + 2);
          pbVar93 = (byte *)(ulong)*puVar94;
        }
      }
      unaff_cr3 = (-1 < (int)pbVar93) << 2;
      pbVar96 = pbVar97;
    }
    else {
                    /* Unresolved local var: wchar_t i@[???] */
      uVar123 = (ulong)*pbVar97 - 0x30;
      pbVar93 = (byte *)0x0;
      unaff_cr3 = ((unaff_cr3 >> 2 & 1) == (unaff_cr3 >> 2 & 1)) << 2;
      if ((uVar123 & 0xffffffff) < 10) {
        pbVar93 = (byte *)0x0;
        do {
          uVar111 = (long)pbVar93 * 10;
          uVar108 = (ulong)pbVar93 & 0xffffffff;
          pbVar96 = pbVar97 + 1;
          pbVar97 = pbVar97 + 1;
          pbVar93 = (byte *)(uVar111 + uVar123);
          if (((uVar111 ^ 0x7fffffff) & 0xffffffff) < (uVar123 & 0xffffffff)) {
            pbVar93 = (byte *)0xffffffffffffffff;
          }
          if (0xccccccc < uVar108) {
            pbVar93 = (byte *)0xffffffffffffffff;
          }
          uVar123 = (ulong)*pbVar96 - 0x30;
        } while ((uVar123 & 0xffffffff) < 10);
      }
      pbVar96 = pbVar97;
    }
  }
  else {
    unaff_cr3 = (unaff_cr3 >> 2 & 1 ^ unaff_cr3 >> 2 & 1) << 2;
    pbVar93 = (byte *)0xffffffffffffffff;
  }
  iVar105 = (int)pbVar93;
  uVar123 = 0;
  pbVar96 = pbVar96 + -1;
  do {
    pbVar97 = pbVar96;
    uVar108 = uVar123;
    pbVar96 = pbVar97 + 1;
    iVar119 = 0x16;
    if (((ulong)*pbVar96 - 0x7b & 0xff) < 0xc6) goto LAB_0101456c;
    bVar92 = *(byte *)(uVar108 * 0x3a + (ulong)*pbVar96 + 0xff8289);
    uVar123 = (ulong)bVar92;
  } while ((uVar123 - 1 & 0xff) < 8);
  fmt = (char *)((long)pbVar97 + 2);
  if (uVar123 == 0x1b) {
    if (-1 < (int)uVar89) goto LAB_0101456c;
    uVar123 = 0;
    if (bVar3) goto LAB_01012b30;
  }
  else {
    if (uVar123 == 0) goto LAB_0101456c;
    if ((int)uVar89 < 0) {
      if (bVar3) {
        return L'\0';
      }
      pop_arg(&local_328,(uint)bVar92,ap);
    }
    else {
      if (bVar3) goto LAB_0101455c;
      local_328.i = (uintmax_t)&((arg *)nl_arg[uVar89 & 0xffffffff].i)->i;
    }
  }
  if ((f->flags & 0x20) != 0) {
    return L'\xffffffff';
  }
  bVar92 = *pbVar96;
  uVar101 = (uint)uVar108;
  local_404 = wVar122 & 0xfffeffff;
  uVar89 = (ulong)bVar92;
  if ((bVar92 & 0xf) == 3 && uVar101 != 0) {
    uVar89 = (ulong)bVar92 & 0xd3;
  }
  fl = local_404;
  if ((wVar122 & 0x2000U) == 0) {
    fl = wVar122;
  }
  uVar102 = (uint)uVar89;
  wVar122 = (wchar_t)uVar103;
  aVar88.i = (uintmax_t)&local_328;
  if (uVar102 < 0x65) {
    if (uVar102 < 0x53) {
      if (((uVar89 - 0x45 & 0xffffffff) < 3) || (uVar89 == 0x41)) {
LAB_01013098:
        bVar125 = iVar105 < 0;
        if ((bool)(bVar125 & unaff_cr3 >> 2)) goto LAB_01014568;
        pbVar96 = (byte *)0x0;
        local_2fc = 0;
        if ((long)local_328.i < 0) {
          auVar134._8_8_ = local_328.i;
          auVar134._0_8_ = in_vs31;
          auVar133._8_8_ = local_328.i;
          auVar133._0_8_ = in_vs31;
          xsnegdpOp(auVar134,auVar133);
          puVar98 = (uchar *)0xff82b7;
LAB_01013178:
          sVar109 = 1;
          bVar1 = false;
        }
        else {
          if ((fl & 0x800U) != 0) {
            puVar98 = (uchar *)0xff82ba;
            goto LAB_01013178;
          }
          sVar109 = (ulong)(uint)fl & 1;
          bVar1 = (fl & 1U) == 0;
          puVar98 = (uchar *)0xff82bd;
          if ((fl & 1U) == 0) {
            puVar98 = &DAT_00ff82b8;
          }
        }
        if (((arg *)local_328.i == (arg *)0x7ff0000000000000) ||
           (0x7ff0000000000000 < (local_328.i & 0x7fffffffffffffff))) {
                    /* Unresolved local var: char * s@[???] */
          uVar123 = sVar109 + 3;
          _pad(f,' ',wVar122,(wchar_t)uVar123,local_404);
          uVar101 = f->flags;
          if ((uVar101 & 0x20) == 0) {
            ___fwritex(puVar98,sVar109,f);
            uVar101 = f->flags;
          }
          if ((uVar101 & 0x20) == 0) {
            puVar98 = (uchar *)0xff8286;
            if ((uVar89 & 0x20) == 0) {
              puVar98 = (uchar *)0xff828a;
            }
            ___fwritex(puVar98,3,f);
          }
          _pad(f,' ',wVar122,(wchar_t)uVar123,fl ^ 0x2000);
          if (uVar123 < (uVar103 & 0xffffffff)) {
            uVar123 = uVar103;
          }
          goto LAB_01012b30;
        }
        fVar56 = frexp((f64)local_328.f,(c_int *)&local_2fc);
        iVar119 = SUB84(fVar56,0);
        uVar126 = (undefined4)((ulong)fVar56 >> 0x20);
        auVar6._8_4_ = in_f0;
        auVar6._0_8_ = in_vs0;
        auVar6._12_4_ = in_register_0000400c;
        auVar77._8_8_ = 2;
        auVar77._0_8_ = in_vs30;
        xscvsxddpOp(auVar77,auVar6);
        auVar7._8_4_ = in_f0;
        auVar7._0_8_ = in_vs0;
        auVar7._12_4_ = in_register_0000400c;
        auVar8._8_4_ = in_f0;
        auVar8._0_8_ = in_vs0;
        auVar8._12_4_ = in_register_0000400c;
        auVar39._8_4_ = iVar119;
        auVar39._0_8_ = in_vs1;
        auVar39._12_4_ = uVar126;
        xsmuldpOp(auVar39,auVar7,auVar8);
        dVar132 = auVar131._8_8_;
        uVar101 = (uint)sVar109;
        if ((double)CONCAT44(in_register_0000400c,in_f0) == dVar132) {
          if ((uVar89 | 0x20) == 0x61) goto LAB_010132fc;
          if (bVar125) {
            pbVar93 = (byte *)0x6;
          }
          uVar123 = (ulong)local_2fc;
        }
        else {
          uVar123 = (ulong)local_2fc;
          local_2fc = local_2fc - 1;
          if ((uVar89 | 0x20) == 0x61) {
LAB_010132fc:
                    /* Unresolved local var: long double round@[???]
                       Unresolved local var: wchar_t re@[???] */
            lVar99 = 9;
            if ((uVar89 & 0x20) == 0) {
              lVar99 = 0;
            }
            if (((ulong)pbVar93 & 0xffffffff) < 0xc) {
              auVar134 = ZEXT416(8);
              in_vs34 = auVar134 | auVar134 << 0x20 | auVar134 << 0x40 | auVar134 << 0x60;
              auVar46._8_4_ = iVar119;
              auVar46._0_8_ = in_vs1;
              auVar46._12_4_ = uVar126;
              auVar80._8_8_ = 2;
              auVar80._0_8_ = in_vs30;
              xscvsxddpOp(auVar80,auVar46);
              auVar65._8_8_ = in_f2;
              auVar65._0_8_ = in_vs2;
              xvcvsxwdpOp(in_vs34,auVar65);
              lVar114 = (0xbU - (long)pbVar93 & 0xffffffff) + 1;
              auVar47._8_4_ = iVar119;
              auVar47._0_8_ = in_vs1;
              auVar47._12_4_ = uVar126;
              auVar48._8_4_ = iVar119;
              auVar48._0_8_ = in_vs1;
              auVar48._12_4_ = uVar126;
              auVar66._8_8_ = in_f2;
              auVar66._0_8_ = in_vs2;
              xsmuldpOp(auVar66,auVar47,auVar48);
              do {
                auVar67._8_8_ = in_f2;
                auVar67._0_8_ = in_vs2;
                auVar74._8_8_ = 0x10;
                auVar74._0_8_ = in_vs27;
                xscvsxddpOp(auVar74,auVar67);
                auVar49._8_4_ = iVar119;
                auVar49._0_8_ = in_vs1;
                auVar49._12_4_ = uVar126;
                auVar50._8_4_ = iVar119;
                auVar50._0_8_ = in_vs1;
                auVar50._12_4_ = uVar126;
                auVar68._8_8_ = in_f2;
                auVar68._0_8_ = in_vs2;
                xsmuldpOp(auVar49,auVar68,auVar50);
                lVar114 = lVar114 + -1;
              } while (lVar114 != 0);
              if (puVar98[lVar99] == '-') {
                auVar26._8_4_ = in_f0;
                auVar26._0_8_ = in_vs0;
                auVar26._12_4_ = in_register_0000400c;
                auVar27._8_4_ = in_f0;
                auVar27._0_8_ = in_vs0;
                auVar27._12_4_ = in_register_0000400c;
                xsnegdpOp(auVar26,auVar27);
                auVar28._8_4_ = in_f0;
                auVar28._0_8_ = in_vs0;
                auVar28._12_4_ = in_register_0000400c;
                auVar29._8_4_ = in_f0;
                auVar29._0_8_ = in_vs0;
                auVar29._12_4_ = in_register_0000400c;
                auVar51._8_4_ = iVar119;
                auVar51._0_8_ = in_vs1;
                auVar51._12_4_ = uVar126;
                xssubdpOp(auVar28,auVar51,auVar29);
                in_vs0 = in_vs0 + in_vs1;
                auVar30._8_4_ = in_f0;
                auVar30._0_8_ = in_vs0;
                auVar30._12_4_ = in_register_0000400c;
                auVar31._8_4_ = in_f0;
                auVar31._0_8_ = in_vs0;
                auVar31._12_4_ = in_register_0000400c;
                xsnegdpOp(auVar30,auVar31);
              }
              else {
                in_vs0 = in_vs0 + in_vs1;
                auVar37._8_4_ = in_f0;
                auVar37._0_8_ = in_vs0;
                auVar37._12_4_ = in_register_0000400c;
                auVar38._8_4_ = in_f0;
                auVar38._0_8_ = in_vs0;
                auVar38._12_4_ = in_register_0000400c;
                auVar55._8_4_ = iVar119;
                auVar55._0_8_ = in_vs1;
                auVar55._12_4_ = uVar126;
                xssubdpOp(auVar37,auVar55,auVar38);
              }
            }
                    /* Unresolved local var: uint64_t y@[???] */
            if (local_2fc == 0) {
              local_313 = 0x30;
              pbVar96 = &local_313;
            }
            else {
              uVar123 = (ulong)((local_2fc ^ (int)local_2fc >> 0x1f) - ((int)local_2fc >> 0x1f));
              pbVar96 = local_312;
              do {
                bVar125 = 9 < uVar123;
                pbVar96 = pbVar96 + -1;
                *pbVar96 = (char)uVar123 + (char)(uVar123 / 10) * -10 | 0x30;
                uVar123 = uVar123 / 10;
              } while (bVar125);
            }
            pbVar93 = pbVar96 + -2;
            *pbVar93 = (char)uVar89 + 0xf;
            bVar92 = 0x2b;
            if ((int)local_2fc < 0) {
              bVar92 = 0x2d;
            }
            pbVar96[-1] = bVar92;
            pbVar96 = local_312;
            do {
              auVar32._8_4_ = in_f0;
              auVar32._0_8_ = in_vs0;
              auVar32._12_4_ = in_register_0000400c;
              auVar52._8_4_ = iVar119;
              auVar52._0_8_ = in_vs1;
              auVar52._12_4_ = uVar126;
                    /* Unresolved local var: wchar_t x@[???] */
              xscvdpsxwsOp(auVar32,auVar52);
              auVar53._8_4_ = iVar119;
              auVar53._0_8_ = in_vs1;
              auVar53._12_4_ = uVar126;
              auVar75._8_8_ = 0x10;
              auVar75._0_8_ = in_vs27;
              xscvsxddpOp(auVar75,auVar53);
              in_f2 = (double)(long)iVar119;
              auVar69._8_8_ = in_f2;
              auVar69._0_8_ = in_vs2;
              auVar70._8_8_ = in_f2;
              auVar70._0_8_ = in_vs2;
              xscvsxddpOp(auVar69,auVar70);
              pbVar97 = pbVar96 + 1;
              *pbVar96 = *(byte *)((long)iVar119 + 0xff82a7) | (byte)(uVar89 & 0x20);
              auVar33._8_4_ = in_f0;
              auVar33._0_8_ = in_vs0;
              auVar33._12_4_ = in_register_0000400c;
              auVar34._8_4_ = in_f0;
              auVar34._0_8_ = in_vs0;
              auVar34._12_4_ = in_register_0000400c;
              auVar71._8_8_ = in_f2;
              auVar71._0_8_ = in_vs2;
              xssubdpOp(auVar33,auVar71,auVar34);
              auVar35._8_4_ = in_f0;
              auVar35._0_8_ = in_vs0;
              auVar35._12_4_ = in_register_0000400c;
              auVar36._8_4_ = in_f0;
              auVar36._0_8_ = in_vs0;
              auVar36._12_4_ = in_register_0000400c;
              auVar54._8_4_ = iVar119;
              auVar54._0_8_ = in_vs1;
              auVar54._12_4_ = uVar126;
              xsmuldpOp(auVar54,auVar35,auVar36);
              bVar125 = (double)CONCAT44(in_register_0000400c,in_f0) != dVar132;
              if (((long)pbVar97 - (long)local_312 == 1) &&
                 (bVar125 || (0 < iVar105 || ((uint)fl >> 3 & 1) != 0))) {
                pbVar97 = pbVar96 + 2;
                pbVar96[1] = 0x2e;
              }
              pbVar96 = pbVar97;
            } while (bVar125);
            sVar121 = (long)local_312 - (long)pbVar93;
            if ((long)iVar105 <= (long)(0x7ffffffd - (sVar121 + (sVar109 | 2)))) {
              sVar120 = (long)pbVar97 - (long)local_312;
              iVar119 = (int)sVar121;
              iVar112 = (iVar119 - (int)local_312) + (int)pbVar97;
              if ((long)(sVar120 - 2) < (long)iVar105 && iVar105 != 0) {
                iVar112 = iVar105 + iVar119 + 2;
              }
              wVar87 = iVar112 + (uVar101 | 2);
              _pad(f,' ',wVar122,wVar87,fl);
              if ((f->flags & 0x20) == 0) {
                ___fwritex(puVar98 + lVar99,sVar109 | 2,f);
              }
              _pad(f,'0',wVar122,wVar87,fl ^ 0x10000);
              if ((f->flags & 0x20) == 0) {
                ___fwritex(local_312,sVar120,f);
              }
              _pad(f,'0',iVar112 - ((int)sVar120 + iVar119),L'\0',L'\0');
              if ((f->flags & 0x20) == 0) {
                ___fwritex(pbVar93,sVar121,f);
              }
              _pad(f,' ',wVar122,wVar87,fl ^ 0x2000);
              uVar123 = (long)wVar87;
              if (wVar87 < wVar122) {
                uVar123 = uVar103;
              }
              goto LAB_01012b30;
            }
            goto LAB_01014568;
          }
          auVar9._8_4_ = in_f0;
          auVar9._0_8_ = in_vs0;
          auVar9._12_4_ = in_register_0000400c;
          auVar10._8_4_ = in_f0;
          auVar10._0_8_ = in_vs0;
          auVar10._12_4_ = in_register_0000400c;
          auVar76._8_8_ = dVar130;
          auVar76._0_8_ = in_vs28;
          xsmuldpOp(auVar9,auVar76,auVar10);
          uVar123 = uVar123 - 0x1d;
          if (bVar125) {
            pbVar93 = (byte *)0x6;
          }
          local_2fc = (uint)uVar123;
        }
        uVar102 = uVar102 | 0x20;
        lVar99 = 0x120;
        if ((int)uVar123 < 0) {
          lVar99 = 0;
        }
        puVar94 = (uint *)((long)local_2f8 + lVar99);
        pbVar97 = abStack_309 + lVar99 + 0xd;
        do {
          pbVar95 = pbVar97;
          auVar11._8_4_ = in_f0;
          auVar11._0_8_ = in_vs0;
          auVar11._12_4_ = in_register_0000400c;
          auVar40._8_4_ = iVar119;
          auVar40._0_8_ = in_vs1;
          auVar40._12_4_ = uVar126;
          xscvdpuxwsOp(auVar11,auVar40);
          *(int *)(pbVar95 + 4) = iVar119;
          auVar41._8_4_ = iVar119;
          auVar41._0_8_ = in_vs1;
          auVar41._12_4_ = uVar126;
          auVar73._8_8_ = 1000000000;
          auVar73._0_8_ = in_vs26;
          xscvsxddpOp(auVar73,auVar41);
          in_f2 = (double)((ulong)fVar56 & 0xffffffff);
          auVar57._8_4_ = iVar119;
          auVar57._0_8_ = in_vs2;
          auVar57._12_4_ = 0;
          auVar58._8_4_ = iVar119;
          auVar58._0_8_ = in_vs2;
          auVar58._12_4_ = 0;
          xscvuxddpOp(auVar57,auVar58);
          auVar12._8_4_ = in_f0;
          auVar12._0_8_ = in_vs0;
          auVar12._12_4_ = in_register_0000400c;
          auVar13._8_4_ = in_f0;
          auVar13._0_8_ = in_vs0;
          auVar13._12_4_ = in_register_0000400c;
          auVar59._8_4_ = iVar119;
          auVar59._0_8_ = in_vs2;
          auVar59._12_4_ = 0;
          xssubdpOp(auVar12,auVar59,auVar13);
          auVar14._8_4_ = in_f0;
          auVar14._0_8_ = in_vs0;
          auVar14._12_4_ = in_register_0000400c;
          auVar15._8_4_ = in_f0;
          auVar15._0_8_ = in_vs0;
          auVar15._12_4_ = in_register_0000400c;
          auVar42._8_4_ = iVar119;
          auVar42._0_8_ = in_vs1;
          auVar42._12_4_ = uVar126;
          xsmuldpOp(auVar42,auVar14,auVar15);
          pbVar97 = pbVar95 + 4;
        } while ((double)CONCAT44(in_register_0000400c,in_f0) != dVar132);
        puVar107 = (uint *)(pbVar95 + 8);
        puVar117 = puVar94;
        if (0 < (int)uVar123) {
          do {
                    /* Unresolved local var: uint32_t carry@[???]
                       Unresolved local var: wchar_t sh@[???] */
            uVar108 = 0x1d;
            if ((uVar123 & 0xffffffff) < 0x1d) {
              uVar108 = uVar123;
            }
            if (puVar117 <= puVar107 + -1) {
              uVar123 = 0;
              puVar104 = puVar107;
              do {
                puVar2 = puVar104 + -1;
                    /* Unresolved local var: uint64_t x@[???] */
                uVar111 = ((ulong)*puVar2 << (uVar108 & 0x7f)) + uVar123;
                uVar123 = uVar111 / 1000000000;
                *puVar2 = (int)uVar111 + (uint)uVar123 * -1000000000;
                puVar113 = puVar104 + -2;
                puVar104 = puVar2;
              } while (puVar117 <= puVar113);
              if (999999999 < uVar111) {
                puVar117 = puVar117 + -1;
                *puVar117 = (uint)uVar123;
              }
            }
            puVar104 = puVar107;
            do {
              puVar107 = puVar104;
              if (puVar107 <= puVar117) break;
              puVar104 = puVar107 + -1;
            } while (puVar107[-1] == 0);
            uVar123 = local_2fc - uVar108;
            local_2fc = (uint)uVar123;
          } while (0 < (int)local_2fc);
        }
        if ((int)uVar123 < 0) {
          do {
                    /* Unresolved local var: uint32_t carry@[???]
                       Unresolved local var: wchar_t sh@[???]
                       Unresolved local var: uint32_t * b@[???] */
            uVar108 = 9;
            if ((-uVar123 & 0xffffffff) < 9) {
              uVar108 = -uVar123;
            }
            if (puVar117 < puVar107) {
              uVar106 = (uint)uVar108;
              uVar110 = 0;
              puVar104 = puVar117 + -1;
              do {
                puVar2 = puVar104 + 1;
                    /* Unresolved local var: uint32_t rm@[???] */
                uVar5 = *puVar2;
                puVar113 = puVar104 + 2;
                *puVar2 = (uVar5 >> (uVar106 & 0x3f)) + uVar110;
                uVar110 = (uVar5 & ~(-1 << (uVar106 & 0x3f))) * (1000000000U >> (uVar106 & 0x3f));
                puVar104 = puVar2;
              } while (puVar113 < puVar107);
              lVar114 = 0;
              if (*puVar117 == 0) {
                lVar114 = 4;
              }
              if (uVar110 != 0) {
                *puVar107 = uVar110;
                puVar107 = puVar107 + 1;
              }
            }
            else {
              lVar114 = 0;
              if (*puVar117 == 0) {
                lVar114 = 4;
              }
            }
            puVar117 = (uint *)((long)puVar117 + lVar114);
            puVar104 = puVar117;
            if (uVar102 == 0x66) {
              puVar104 = puVar94;
            }
            if ((long)(((ulong)(pbVar93 + 0x19) & 0xffffffff) / 9 + 1) <
                (long)puVar107 - (long)puVar104 >> 2) {
              puVar107 = puVar104 + ((ulong)(pbVar93 + 0x19) & 0xffffffff) / 9 + 1;
            }
            uVar123 = local_2fc + uVar108;
            local_2fc = (uint)uVar123;
          } while ((int)local_2fc < 0);
        }
        uVar123 = 0;
        if (puVar117 < puVar107) {
          uVar123 = (ulong)((long)puVar94 - (long)puVar117) >> 2;
          uVar123 = uVar123 + (uVar123 & 0x1fffffff) * 8;
          if (9 < *puVar117) {
            uVar106 = 10;
            do {
              uVar106 = uVar106 * 10;
              uVar123 = uVar123 + 1;
            } while (uVar106 <= *puVar117);
          }
        }
        bVar125 = (int)pbVar93 != 0;
        uVar108 = uVar123;
        if ((uVar89 | 0x20) == 0x66) {
          uVar108 = 0;
        }
        pbVar97 = pbVar93 + (-(ulong)(uVar102 == 0x67 && bVar125) - uVar108);
        if ((long)(int)pbVar97 <
            ((long)puVar107 - (long)puVar94 >> 2) + ((long)puVar107 - (long)puVar94) * 2 + -9) {
                    /* Unresolved local var: uint32_t x@[???] */
          iVar105 = (int)(pbVar97 + 0x2400);
          uVar108 = (long)(iVar105 / 9 + (iVar105 >> 0x1f)) - ((long)iVar105 * 0x38e38e39 >> 0x3f);
          lVar114 = (long)(pbVar97 + 0x2400) - (uVar108 + (uVar108 & 0x1fffffff) * 8);
          uVar111 = 10;
          iVar105 = (int)lVar114;
          if (iVar105 < 8) {
            auVar83._8_8_ = uVar138;
            auVar83._0_8_ = uVar137;
            auVar84._8_8_ = uVar138;
            auVar84._0_8_ = uVar137;
            xxpermdiOp(auVar83,auVar84,in_vs35);
            uVar111 = (0xbU - lVar114 & 0xfffffffc) - 4;
            lVar114 = ((uVar111 & 0xffffffff) >> 2) + 1;
            auVar16._8_4_ = 7 - iVar105;
            auVar16._0_8_ = in_vs0;
            auVar16._12_4_ = 0;
            xxspltwOp(auVar16,in_vs34);
            do {
              auVar133 = in_vs35;
              auVar134 = ZEXT416(10);
              auVar134 = auVar134 | auVar134 << 0x20 | auVar134 << 0x40 | auVar134 << 0x60;
              in_vs35 = altv207_31(auVar133,auVar134);
              lVar114 = lVar114 + -1;
            } while (lVar114 != 0);
            in_f0 = (undefined4)uVar111;
            in_register_0000400c = 0;
            auVar81._8_8_ = uVar136;
            auVar81._0_8_ = uVar135;
            auVar82._8_8_ = uVar136;
            auVar82._0_8_ = uVar135;
            xxpermdiOp(auVar81,auVar82,auVar134);
            auVar17._8_4_ = in_f0;
            auVar17._0_8_ = in_vs0;
            auVar17._12_4_ = 0;
            auVar18._8_4_ = in_f0;
            auVar18._0_8_ = in_vs0;
            auVar18._12_4_ = 0;
            xxspltwOp(auVar17,auVar18);
            auVar19._8_4_ = in_f0;
            auVar19._0_8_ = in_vs0;
            auVar19._12_4_ = 0;
            auVar134 = vectorCompareGreaterThanUnsignedWord(auVar19 | auVar134,in_vs34);
            xxselOp(in_vs35,auVar133,auVar134);
            xxpermdiOp(auVar134,auVar134,in_vs35);
            auVar134 = altv207_31(auVar134,in_vs35);
            xxspltwOp(auVar134,in_vs35);
            in_vs34 = altv207_31(auVar134,in_vs35);
            auVar20._8_4_ = in_f0;
            auVar20._0_8_ = in_vs0;
            auVar20._12_4_ = 0;
            xxpermdiOp(in_vs34,in_vs34,auVar20);
            uVar111 = uVar111 & 0xffffffff;
          }
          lVar114 = (long)(int)uVar108;
          uVar106 = puVar94[lVar114 + -0x3ff];
          puVar104 = puVar94 + lVar114 + -0x3ff;
                    /* Unresolved local var: long double round@[???]
                       Unresolved local var: long double small@[???] */
          uVar115 = uVar106 / uVar111;
          iVar105 = (int)uVar111;
          uVar108 = (ulong)uVar106 - (long)(int)uVar115 * (long)iVar105;
          iVar112 = (int)uVar108;
          if (iVar112 != 0 || puVar94 + lVar114 + -0x3fe != puVar107) {
            auVar21._8_4_ = in_f0;
            auVar21._0_8_ = in_vs0;
            auVar21._12_4_ = in_register_0000400c;
            auVar78._8_8_ = 2;
            auVar78._0_8_ = in_vs30;
            xscvsxddpOp(auVar78,auVar21);
            auVar22._8_4_ = in_f0;
            auVar22._0_8_ = in_vs0;
            auVar22._12_4_ = in_register_0000400c;
            auVar23._8_4_ = in_f0;
            auVar23._0_8_ = in_vs0;
            auVar23._12_4_ = in_register_0000400c;
            auVar72._8_8_ = dVar129;
            auVar72._0_8_ = in_vs25;
            xsdivdpOp(auVar22,auVar72,auVar23);
            if (((uVar115 & 1) != 0) ||
               (((iVar105 == 1000000000 && (puVar117 < puVar104)) &&
                ((puVar94[lVar114 + -0x400] & 1) != 0)))) {
              auVar43._8_4_ = iVar119;
              auVar43._0_8_ = in_vs1;
              auVar43._12_4_ = uVar126;
              auVar79._8_8_ = 2;
              auVar79._0_8_ = in_vs30;
              xscvsxddpOp(auVar79,auVar43);
              in_vs0 = in_vs0 + in_vs1;
            }
            auVar134 = ZEXT416(1);
            in_vs34 = auVar134 | auVar134 << 0x20 | auVar134 << 0x40 | auVar134 << 0x60;
            auVar60._8_4_ = iVar119;
            auVar60._0_8_ = in_vs2;
            auVar60._12_4_ = 0;
            xvcvsxwdpOp(in_vs34,auVar60);
            if (iVar112 != (int)(uVar111 >> 1) || puVar94 + lVar114 + -0x3fe != puVar107) {
              in_f2 = dVar128;
            }
            dVar132 = dVar127;
            if (uVar111 >> 1 <= (uVar108 & 0xffffffff)) {
              dVar132 = in_f2;
            }
            uVar126 = (undefined4)((ulong)dVar132 >> 0x20);
            if ((!bVar1) && (*puVar98 == '-')) {
              in_f2 = -NAN;
              auVar61._8_8_ = 0xffffffffffffffff;
              auVar61._0_8_ = in_vs2;
              auVar62._8_8_ = 0xffffffffffffffff;
              auVar62._0_8_ = in_vs2;
              xscvsxddpOp(auVar61,auVar62);
              auVar24._8_4_ = in_f0;
              auVar24._0_8_ = in_vs0;
              auVar24._12_4_ = in_register_0000400c;
              auVar25._8_4_ = in_f0;
              auVar25._0_8_ = in_vs0;
              auVar25._12_4_ = in_register_0000400c;
              auVar63._8_8_ = 0xffffffffffffffff;
              auVar63._0_8_ = in_vs2;
              xsmuldpOp(auVar24,auVar63,auVar25);
              auVar44._8_4_ = SUB84(dVar132,0);
              auVar44._0_8_ = in_vs1;
              auVar44._12_4_ = uVar126;
              auVar45._8_4_ = SUB84(dVar132,0);
              auVar45._0_8_ = in_vs1;
              auVar45._12_4_ = uVar126;
              auVar64._8_8_ = 0xffffffffffffffff;
              auVar64._0_8_ = in_vs2;
              xsmuldpOp(auVar44,auVar64,auVar45);
            }
            in_vs1 = in_vs0 + in_vs1;
            puVar94[lVar114 + -0x3ff] = uVar106 - iVar112;
            if (dVar132 != (double)CONCAT44(in_register_0000400c,in_f0)) {
              uVar106 = (uVar106 - iVar112) + iVar105;
              puVar94[lVar114 + -0x3ff] = uVar106;
              if (999999999 < uVar106) {
                puVar100 = (undefined4 *)((long)auStack_12f0 + lVar99 + lVar114 * 4);
                do {
                  puVar100[-1] = 0;
                  puVar104 = puVar100 + -2;
                  if (puVar104 < puVar117) {
                    puVar117 = puVar117 + -1;
                    *puVar117 = 0;
                  }
                  iVar105 = puVar100[-2];
                  puVar100[-2] = iVar105 + 1U;
                  puVar100 = puVar100 + -1;
                } while (999999999 < iVar105 + 1U);
              }
              uVar123 = (ulong)((long)puVar94 - (long)puVar117) >> 2;
              uVar123 = uVar123 + (uVar123 & 0x1fffffff) * 8;
              if (9 < *puVar117) {
                uVar106 = 10;
                do {
                  uVar106 = uVar106 * 10;
                  uVar123 = uVar123 + 1;
                } while (uVar106 <= *puVar117);
              }
            }
          }
          if (puVar104 + 1 < puVar107) {
            puVar107 = puVar104 + 1;
          }
        }
        do {
          puVar104 = puVar107;
          bVar1 = puVar117 < puVar104;
          unaff_cr3 = bVar1 << 2;
          if (!bVar1) break;
          puVar107 = puVar104 + -1;
        } while (puVar104[-1] == 0);
        iVar105 = (int)uVar123;
        if (uVar102 != 0x67) {
          uVar102 = fl & 8;
        }
        else {
          pbVar97 = (byte *)0x1;
          if (bVar125) {
            pbVar97 = pbVar93;
          }
          bVar125 = iVar105 < (int)pbVar97;
          uVar89 = ((ulong)(bVar125 && -5 < iVar105) | 0xfffffffe) + uVar89;
          uVar108 = 0xffffffffffffffff;
          if (bVar125 && -5 < iVar105) {
            uVar108 = ~uVar123;
          }
          pbVar93 = pbVar97 + uVar108;
          uVar102 = fl & 8;
          if ((fl & 8U) == 0) {
            uVar108 = 9;
            if (((bVar1) && (uVar102 = puVar104[-1], uVar102 != 0)) &&
               (uVar108 = 0,
               (((long)(int)uVar102 * -0x33333333 & 1U) << 0x1f |
               ((long)(int)uVar102 * -0x33333333 & 0xffffffffU) >> 1) < 0x1999999a)) {
              uVar106 = 10;
              uVar108 = 0;
              do {
                uVar106 = uVar106 * 10;
                uVar108 = uVar108 + 1;
              } while (uVar102 == (uVar102 / uVar106) * uVar106);
              uVar108 = uVar108 & 0xffffffff;
            }
            iVar119 = (int)pbVar93;
            lVar99 = ((long)puVar104 - (long)puVar94 >> 2) + ((long)puVar104 - (long)puVar94) * 2;
            if ((uVar89 & 0xffffffdf) != 0x46) {
              lVar99 = iVar105 + lVar99;
            }
            uVar108 = (lVar99 - uVar108) - 9;
            pbVar97 = (byte *)(uVar108 & ~((long)uVar108 >> 0x3f));
            pbVar93 = (byte *)(long)iVar119;
            if ((long)pbVar97 < (long)iVar119) {
              pbVar93 = pbVar97;
            }
            uVar102 = 0;
          }
        }
        iVar119 = (int)pbVar93;
        bVar125 = ((ulong)pbVar93 & 0xffffffff) == 0;
        iVar112 = 0x7ffffffd;
        if (bVar125 && uVar102 == 0) {
          iVar112 = 0x7ffffffe;
        }
        if (iVar119 <= iVar112) {
          iVar112 = iVar105 >> 0x1f;
          iVar86 = (int)(pbVar93 + (ulong)(iVar119 != 0 || uVar102 != 0) + 1);
          if ((uVar89 & 0xffffffdf) == 0x46) {
            if (0x7fffffff - iVar86 < iVar105) goto LAB_01014568;
            uVar123 = uVar123 & ~(long)iVar112;
          }
          else {
                    /* Unresolved local var: uint64_t y@[???] */
            pbVar97 = local_312;
            if ((uVar123 & 0xffffffff) != 0) {
              uVar123 = (uVar123 ^ (long)iVar112) - (long)iVar112 & 0xffffffff;
              do {
                bVar4 = 9 < uVar123;
                pbVar97 = pbVar97 + -1;
                *pbVar97 = (char)uVar123 + (char)(uVar123 / 10) * -10 | 0x30;
                uVar123 = uVar123 / 10;
              } while (bVar4);
            }
            if ((long)local_312 - (long)pbVar97 < 2) {
              pbVar96 = (byte *)0x2;
              if (2 < (long)(local_312 + (1 - (long)pbVar97))) {
                pbVar96 = local_312 + (1 - (long)pbVar97);
              }
              pbVar96 = pbVar97 + (long)(pbVar96 + (-0xc - (long)auStack_31e));
              do {
                pbVar97 = pbVar97 + -1;
                *pbVar97 = 0x30;
                pbVar96 = pbVar96 + -1;
              } while (pbVar96 != (byte *)0x0);
            }
            pbVar96 = pbVar97 + -2;
            *pbVar96 = (byte)uVar89;
            bVar92 = 0x2b;
            if (iVar105 < 0) {
              bVar92 = 0x2d;
            }
            pbVar97[-1] = bVar92;
            uVar123 = (long)local_312 - (long)pbVar96;
            if ((long)(0x7fffffffU - (long)(pbVar93 + (ulong)(iVar119 != 0 || uVar102 != 0) + 1) &
                      0xffffffff) < (long)uVar123) goto LAB_01014568;
          }
          iVar86 = (int)uVar123 + iVar86;
          if (iVar86 <= (int)(uVar101 ^ 0x7fffffff)) {
            wVar87 = iVar86 + uVar101;
            _pad(f,' ',wVar122,wVar87,fl);
            if ((f->flags & 0x20) == 0) {
              ___fwritex(puVar98,sVar109,f);
            }
            _pad(f,'0',wVar122,wVar87,fl ^ 0x10000);
            if (((uint)uVar89 & 0xffffffdf) == 0x46) {
              if (puVar94 < puVar117) {
                puVar117 = puVar94;
              }
              puVar107 = puVar117;
              do {
                    /* Unresolved local var: char * s@[???] */
                    /* Unresolved local var: uint64_t y@[???] */
                if ((ulong)*puVar107 == 0) {
                  pbVar96 = abStack_309;
                  if (puVar107 == puVar117) {
LAB_010141c4:
                    local_30a = 0x30;
                    pbVar96 = &local_30a;
                  }
                  else {
LAB_0101419c:
                    pbVar97 = pbVar96 + -1;
                    if (local_312 < pbVar96 + -1) {
                      pbVar97 = local_312;
                    }
                    lVar99 = (long)pbVar96 - (long)pbVar97;
                    do {
                      pbVar96 = pbVar96 + -1;
                      *pbVar96 = 0x30;
                      lVar99 = lVar99 + -1;
                    } while (lVar99 != 0);
                  }
                }
                else {
                  uVar123 = (ulong)*puVar107;
                  pbVar96 = abStack_309;
                  lVar99 = 8;
                  do {
                    lVar114 = lVar99;
                    bVar1 = 9 < uVar123;
                    pbVar96 = pbVar96 + -1;
                    *pbVar96 = (char)uVar123 + (char)(uVar123 / 10) * -10 | 0x30;
                    uVar123 = uVar123 / 10;
                    lVar99 = lVar114 + -1;
                  } while (bVar1);
                  pbVar96 = local_312 + lVar114;
                  if (puVar107 == puVar117) {
                    if (lVar114 == 9) goto LAB_010141c4;
                  }
                  else if (1 < lVar114 + 1) goto LAB_0101419c;
                }
                if ((f->flags & 0x20) == 0) {
                  ___fwritex(pbVar96,(long)abStack_309 - (long)pbVar96,f);
                }
                puVar107 = puVar107 + 1;
              } while (puVar107 <= puVar94);
              if ((!bVar125 || uVar102 != 0) && ((f->flags & 0x20) == 0)) {
                ___fwritex((uchar *)0xff8284,1,f);
              }
              if ((puVar107 < puVar104) && (0 < iVar119)) {
                do {
                    /* Unresolved local var: char * s@[???] */
                    /* Unresolved local var: uint64_t y@[???] */
                  pbVar96 = abStack_309;
                  if ((ulong)*puVar107 == 0) {
LAB_01014274:
                    pbVar97 = pbVar96 + -1;
                    if (local_312 < pbVar96 + -1) {
                      pbVar97 = local_312;
                    }
                    lVar99 = (long)pbVar96 - (long)pbVar97;
                    do {
                      pbVar96 = pbVar96 + -1;
                      *pbVar96 = 0x30;
                      lVar99 = lVar99 + -1;
                    } while (lVar99 != 0);
                  }
                  else {
                    uVar123 = (ulong)*puVar107;
                    do {
                      bVar125 = 9 < uVar123;
                      pbVar96 = pbVar96 + -1;
                      *pbVar96 = (char)uVar123 + (char)(uVar123 / 10) * -10 | 0x30;
                      uVar123 = uVar123 / 10;
                    } while (bVar125);
                    if (local_312 < pbVar96) goto LAB_01014274;
                  }
                  if ((f->flags & 0x20) == 0) {
                    pbVar97 = (byte *)0x9;
                    if (((ulong)pbVar93 & 0xffffffff) < 9) {
                      pbVar97 = pbVar93;
                    }
                    ___fwritex(pbVar96,(ulong)pbVar97 & 0xffffffff,f);
                  }
                  puVar107 = puVar107 + 1;
                  iVar119 = (int)(pbVar93 + -9);
                } while ((puVar107 < puVar104) &&
                        (iVar105 = (int)pbVar93, pbVar93 = pbVar93 + -9, 9 < iVar105));
              }
              _pad(f,'0',iVar119 + L'\t',L'\t',L'\0');
            }
            else {
              if (-1 < iVar119) {
                puVar94 = puVar117;
                puVar107 = puVar117 + 1;
                if (bVar1) {
                  puVar107 = puVar104;
                }
                do {
                    /* Unresolved local var: char * s@[???] */
                    /* Unresolved local var: uint64_t y@[???] */
                  if ((ulong)*puVar94 == 0) {
                    local_30a = 0x30;
                    pbVar97 = &local_30a;
                  }
                  else {
                    uVar123 = (ulong)*puVar94;
                    pbVar97 = abStack_309;
                    do {
                      bVar125 = 9 < uVar123;
                      pbVar97 = pbVar97 + -1;
                      *pbVar97 = (char)uVar123 + (char)(uVar123 / 10) * -10 | 0x30;
                      uVar123 = uVar123 / 10;
                    } while (bVar125);
                  }
                  if (puVar94 == puVar117) {
                    if ((f->flags & 0x20) == 0) {
                      ___fwritex(pbVar97,1,f);
                    }
                    pbVar97 = pbVar97 + 1;
                    if ((((ulong)pbVar93 & 0xffffffff) != 0 || uVar102 != 0) &&
                       ((f->flags & 0x20) == 0)) {
                      ___fwritex((uchar *)0xff8284,1,f);
                    }
                  }
                  else if (local_312 < pbVar97) {
                    lVar99 = (long)pbVar97 - (long)local_312;
                    do {
                      pbVar97 = pbVar97 + -1;
                      *pbVar97 = 0x30;
                      lVar99 = lVar99 + -1;
                    } while (lVar99 != 0);
                  }
                  sVar109 = (long)abStack_309 - (long)pbVar97;
                  if ((f->flags & 0x20) == 0) {
                    uVar123 = (ulong)pbVar93 & 0xffffffff;
                    if ((long)sVar109 < (long)((ulong)pbVar93 & 0xffffffff)) {
                      uVar123 = sVar109;
                    }
                    ___fwritex(pbVar97,uVar123,f);
                  }
                  pbVar93 = pbVar93 + -sVar109;
                  iVar119 = (int)pbVar93;
                  if (puVar107 <= puVar94 + 1) break;
                  puVar94 = puVar94 + 1;
                } while (-1 < iVar119);
              }
              _pad(f,'0',iVar119 + L'\x12',L'\x12',L'\0');
              if ((f->flags & 0x20) == 0) {
                ___fwritex(pbVar96,(long)local_312 - (long)pbVar96,f);
              }
            }
            _pad(f,' ',wVar122,wVar87,fl ^ 0x2000);
            uVar123 = (long)wVar87;
            if (wVar87 < wVar122) {
              uVar123 = uVar103;
            }
            goto LAB_01012b30;
          }
        }
        goto LAB_01014568;
      }
      if (uVar89 == 0x43) {
        if ((arg *)local_328.i == (arg *)0x0) {
          local_329 = 0;
          goto LAB_01013f04;
        }
        local_348[0].i._0_4_ = (int)local_328.i;
        uVar89 = 0xffffffffffffffff;
        local_348[0].i._4_4_ = 0;
        local_328.i = (uintmax_t)local_348;
        goto LAB_01013490;
      }
    }
    else if (uVar102 < 0x61) {
      if (uVar89 == 0x53) {
        if (((ulong)pbVar93 & 0xffffffff) == 0) {
          _pad(f,' ',wVar122,L'\0',fl);
          uVar123 = 0;
          goto LAB_01014444;
        }
        uVar89 = (ulong)iVar105;
LAB_01013490:
        pwVar124 = (wchar_t *)((long)local_328.p + -4);
        uVar123 = 0;
        pwVar118 = pwVar124;
        while( true ) {
          pwVar118 = pwVar118 + 1;
          if (*pwVar118 == L'\0') break;
          wVar87 = _wctomb((char *)auStack_34c,*pwVar118);
          if (wVar87 < L'\0') {
            return L'\xffffffff';
          }
          if ((uVar89 - uVar123 < (ulong)(uint)wVar87) ||
             (uVar123 = uVar123 + (uint)wVar87, uVar89 <= uVar123)) break;
        }
        iVar119 = 0x4b;
        if (0x7fffffff < uVar123) goto LAB_0101456c;
        _pad(f,' ',wVar122,(wchar_t)uVar123,fl);
        if (uVar123 == 0) {
          uVar123 = 0;
        }
        else {
          uVar89 = 0;
          do {
            pwVar124 = pwVar124 + 1;
            if (*pwVar124 == L'\0') break;
            wVar87 = _wctomb((char *)auStack_34c,*pwVar124);
            uVar89 = uVar89 + (long)wVar87;
            unaff_cr3 = (uVar123 < uVar89) << 2;
            if (uVar123 < uVar89) break;
            if ((f->flags & 0x20) == 0) {
              ___fwritex(auStack_34c,(long)wVar87,f);
            }
          } while (uVar89 < uVar123);
        }
LAB_01014444:
        wVar87 = (wchar_t)uVar123;
        _pad(f,' ',wVar122,wVar87,fl ^ 0x2000);
        uVar123 = (long)wVar87;
        if (wVar87 < wVar122) {
          uVar123 = uVar103;
        }
        goto LAB_01012b30;
      }
      if (uVar89 == 0x58) goto LAB_01013104;
    }
    else {
      if (uVar102 == 0x61) goto LAB_01013098;
      if (uVar89 == 99) {
        local_329 = local_328.i._0_1_;
LAB_01013f04:
        puVar98 = (uchar *)0xff829d;
        sVar109 = 0;
        pbVar93 = (byte *)0x1;
        str.i = (uintmax_t)&local_329;
        goto LAB_01013f20;
      }
      if (uVar89 == 100) goto LAB_0101306c;
    }
LAB_010132d4:
    puVar98 = (uchar *)0xff829d;
    sVar109 = 0;
    local_404 = fl;
  }
  else {
    if (uVar102 < 0x6e) {
      if ((uVar89 - 0x65 & 0xffffffff) < 3) goto LAB_01013098;
      if (uVar89 != 0x69) {
        if (uVar89 != 0x6d) goto LAB_010132d4;
        piVar91 = __errno_location();
        str.p = _strerror(*piVar91);
        goto LAB_010133b4;
      }
LAB_0101306c:
      if (-1 < (long)local_328.i) {
        if ((fl & 0x800U) == 0) {
          sVar109 = (ulong)(uint)fl & 1;
          puVar98 = (uchar *)0xff829f;
          if ((fl & 1U) == 0) {
            puVar98 = (uchar *)0xff829d;
          }
        }
        else {
          puVar98 = (uchar *)0xff829e;
          sVar109 = 1;
        }
        goto LAB_01013be0;
      }
      local_328.i = -local_328.i;
      puVar98 = (uchar *)0xff829d;
      sVar109 = 1;
LAB_01013be8:
      aVar90.i = local_328.i;
      str.i = (uintmax_t)&local_328;
      do {
        bVar125 = (arg *)0x9 < aVar90.i;
        str.i = (long)str.p - 1;
        *(byte *)str.p = (char)aVar90.i + (char)(aVar90.i / 10) * -10 | 0x30;
        aVar90.i = aVar90.i / 10;
      } while (bVar125);
      aVar90.i = 1;
    }
    else if (uVar102 < 0x73) {
      if (uVar89 == 0x6e) {
        uVar123 = 0;
        if (uVar101 < 3) {
          if (uVar108 == 0) {
            *(wchar_t *)local_328.p = wVar87;
            goto LAB_01012b30;
          }
          if (uVar108 != 1) {
            if (uVar108 != 2) goto LAB_01012b30;
          }
        }
        else {
          if (uVar101 < 6) {
            if (uVar108 == 3) {
              *(short *)local_328.p = (short)lVar116;
            }
            else if (uVar108 == 4) {
              *(char *)local_328.p = (char)lVar116;
            }
            goto LAB_01012b30;
          }
          if (uVar101 != 6) {
            if (uVar108 != 7) goto LAB_01012b30;
          }
        }
        *(long *)local_328.p = (long)wVar87;
        goto LAB_01012b30;
      }
      if (uVar89 == 0x6f) {
        str.i = (uintmax_t)&local_328.i;
        if ((arg *)local_328.i != (arg *)0x0) {
          aVar90.i = local_328.i;
          do {
            bVar92 = (byte)aVar90.i;
            aVar90.i = aVar90.i >> 3;
            str.i = str.i - 1;
            *(byte *)str.p = bVar92 & 7 | 0x30;
          } while ((arg *)aVar90.i != (arg *)0x0);
        }
        sVar109 = 0;
        iVar119 = (int)&local_328 + 1 + (int)-str.i;
        if ((long)((long)&local_328 + -str.i) < (long)iVar105) {
          iVar119 = iVar105;
        }
        if ((fl & 8U) == 0) {
          iVar119 = iVar105;
        }
        iVar105 = iVar119;
        puVar98 = (uchar *)0xff829d;
        aVar90.i = local_328.i;
      }
      else {
        if (uVar89 != 0x70) goto LAB_010132d4;
        fl = fl | 8;
        uVar89 = 0x78;
        iVar119 = 0x10;
        if (0x10 < ((ulong)pbVar93 & 0xffffffff)) {
          iVar119 = iVar105;
        }
        iVar105 = iVar119;
LAB_01013104:
        if ((arg *)local_328.i == (arg *)0x0) {
          puVar98 = (uchar *)0xff829d;
          sVar109 = 0;
          goto LAB_01013c18;
        }
        aVar90.i = local_328.i;
        str.i = (uintmax_t)&local_328;
        do {
          uVar123 = aVar90.i & 0xf;
          aVar90.i = aVar90.i >> 4;
          str.i = (long)str.p - 1;
          *(byte *)str.p = *(byte *)(uVar123 + 0xff82a7) | (byte)uVar89 & 0x20;
        } while ((arg *)aVar90.i != (arg *)0x0);
        bVar125 = (fl & 8U) == 0;
        aVar90.i = 1;
        puVar98 = (uchar *)((uVar89 >> 4) + 0xff829d);
        if (bVar125) {
          puVar98 = (uchar *)0xff829d;
        }
        sVar109 = 2;
        if (bVar125) {
          sVar109 = 0;
        }
      }
    }
    else {
      if (uVar102 == 0x73) {
        str.i = local_328.i;
        if ((arg *)local_328.i == (arg *)0x0) {
          str.p = &((arg *)0xff8296)->i;
        }
LAB_010133b4:
        pbVar96 = (byte *)0x7fffffff;
        if (((ulong)pbVar93 & 0xffffffff) < 0x7fffffff) {
          pbVar96 = pbVar93;
        }
        pbVar93 = (byte *)strnlen(str.p,(ulong)pbVar96 & 0xffffffff);
        if ((iVar105 < 0) && (*(byte *)((long)str.p + (long)pbVar93) != 0)) goto LAB_01014568;
        puVar98 = (uchar *)0xff829d;
        sVar109 = 0;
        aVar88.i = (long)str.p + (long)pbVar93;
        goto LAB_01013f20;
      }
      if (uVar89 != 0x75) {
        if (uVar89 != 0x78) goto LAB_010132d4;
        goto LAB_01013104;
      }
      puVar98 = (uchar *)0xff829d;
      sVar109 = 0;
LAB_01013be0:
                    /* Unresolved local var: uint64_t y@[???] */
      if ((arg *)local_328.i != (arg *)0x0) goto LAB_01013be8;
LAB_01013c18:
      aVar90.i = 0;
      str.i = (uintmax_t)&local_328.i;
    }
    if ((bool)(iVar105 < 0 & unaff_cr3 >> 2)) goto LAB_01014568;
    if ((bool)(unaff_cr3 >> 2)) {
      fl = fl & 0xfffeffff;
    }
    local_404 = fl;
    if ((arg *)aVar90.i == (arg *)0x0 && iVar105 == 0) {
      pbVar93 = (byte *)0x0;
      str.i = (uintmax_t)&local_328.i;
    }
    else {
      pbVar96 = (byte *)((long)&local_328.i + ((ulong)((arg *)aVar90.i == (arg *)0x0) - (long)str.p)
                        );
      pbVar93 = (byte *)(long)iVar105;
      if ((long)iVar105 < (long)pbVar96) {
        pbVar93 = pbVar96;
      }
    }
  }
LAB_01013f20:
  sVar120 = (long)aVar88.p - (long)str.p;
  sVar121 = (long)(int)pbVar93;
  if ((long)(int)pbVar93 < (long)sVar120) {
    sVar121 = sVar120;
  }
  if ((wchar_t)sVar121 <= L'\x7fffffff' - (int)sVar109) {
    iVar119 = 0x4b;
    wVar87 = (wchar_t)(sVar109 + sVar121);
    uVar123 = sVar109 + sVar121;
    if (wVar87 < wVar122) {
      uVar123 = uVar103;
    }
    if ((0x7fffffffU - lVar116 & 0xffffffff) < (uVar123 & 0xffffffff)) goto LAB_0101456c;
    wVar122 = (wchar_t)uVar123;
    _pad(f,' ',wVar122,wVar87,local_404);
    if ((f->flags & 0x20) == 0) {
      ___fwritex(puVar98,sVar109,f);
    }
    _pad(f,'0',wVar122,wVar87,local_404 ^ 0x10000);
    _pad(f,'0',(wchar_t)sVar121,(wchar_t)sVar120,L'\0');
    if ((f->flags & 0x20) == 0) {
      ___fwritex(str.p,sVar120,f);
    }
    _pad(f,' ',wVar122,wVar87,local_404 ^ 0x2000);
    goto LAB_01012b30;
  }
LAB_01014568:
  iVar119 = 0x4b;
  goto LAB_0101456c;
LAB_0101455c:
  nl_type[uVar89 & 0xffffffff] = (uint)bVar92;
  goto LAB_01012b2c;
}

