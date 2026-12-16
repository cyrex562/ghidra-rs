
int printf_core(FILE_conflict *f,char *fmt,va_list *ap,arg *nl_arg,int *nl_type)

{
  bool bVar1;
  bool bVar2;
  byte *pbVar3;
  undefined4 *puVar4;
  bool bVar5;
  ulonglong uVar6;
  char *pcVar10;
  ulonglong uVar7;
  uchar *puVar11;
  usize uVar12;
  size_t sVar13;
  longlong lVar8;
  ulonglong uVar9;
  int *piVar14;
  uint uVar16;
  ulonglong uVar15;
  undefined1 uVar18;
  int iVar17;
  ulonglong uVar19;
  longlong lVar20;
  uint *puVar21;
  byte *pbVar22;
  byte bVar23;
  ulonglong uVar24;
  uint uVar26;
  ulonglong uVar25;
  uint uVar27;
  uchar uVar28;
  uint fl;
  int iVar29;
  ulonglong uVar30;
  ulonglong uVar31;
  ulonglong uVar32;
  int l;
  longlong lVar33;
  uint uVar34;
  byte *pbVar35;
  ulonglong uVar36;
  ulonglong uVar37;
  uchar *s;
  ulonglong uVar38;
  int w;
  ulonglong uVar39;
  longlong lVar40;
  longlong lVar41;
  byte in_cr0;
  byte in_cr1;
  byte in_cr2;
  byte bVar42;
  byte in_cr3;
  byte bVar43;
  byte unaff_cr4;
  byte in_cr5;
  byte in_cr6;
  byte in_cr7;
  double dVar44;
  anon_union_8_2_43a57ca4 __u;
  double dVar45;
  double dVar46;
  double dVar47;
  double dVar48;
  double dVar49;
  double dVar50;
  double dVar51;
  double dVar52;
  double dVar53;
  u64 uVar54;
  undefined1 uStack00000000;
  f64 in_stack_fffffc28;
  u64 in_stack_fffffc30;
  byte *local_3b4;
  uint local_3b0;
  uchar *local_3ac;
  uint local_2f0;
  int iStack_2ec;
  uchar auStack_2dc [4];
  uint local_2d8;
  undefined4 local_2d4;
  undefined1 local_2b9;
  arg local_2b8;
  undefined1 auStack_2aa [11];
  undefined1 local_29f;
  byte local_29e [8];
  undefined1 local_296;
  undefined1 auStack_295 [13];
  uint local_288 [2];
  undefined1 auStack_280 [500];
  uint local_8c;
  
  uVar39 = ZEXT48(fmt);
                    /* Unresolved local var: arg arg@[???]
                       Unresolved local var: char[24] buf@[???]
                       Unresolved local var: wchar_t[2] wc@[???]
                       Unresolved local var: char[4] mb@[???]
                       Unresolved local var: char * s@[???]
                       Unresolved local var: uint32_t l10n@[???]
                       Unresolved local var: int cnt@[???]
                       Unresolved local var: int l@[???]
                       Unresolved local var: char * z@[???]
                       Unresolved local var: int argpos@[???]
                       Unresolved local var: uint32_t fl@[???]
                       Unresolved local var: int w@[???]
                       Unresolved local var: int p@[???]
                       Unresolved local var: int xp@[???]
                       Unresolved local var: uint32_t st@[???]
                       Unresolved local var: uint32_t ps@[???]
                       Unresolved local var: int pl@[???]
                       Unresolved local var: int t@[???]
                       Unresolved local var: char * prefix@[???]
                       Unresolved local var: wchar_t * ws@[???]
                       Unresolved local var: size_t i@[???]
                       Unresolved local var: char * a@[???] */
  uVar6 = ZEXT48(&uStack00000000);
  local_8c = (uint)(in_cr0 & 0xf) << 0x1c | (uint)(in_cr1 & 0xf) << 0x18 |
             (uint)(in_cr2 & 0xf) << 0x14 | (uint)(in_cr3 & 0xf) << 0x10 |
             (uint)(unaff_cr4 & 0xf) << 0xc | (uint)(in_cr5 & 0xf) << 8 | (uint)(in_cr6 & 0xf) << 4
             | (uint)(in_cr7 & 0xf);
  bVar43 = (f == (FILE_conflict *)0x0) << 1;
                    /* Unresolved local var: uint32_t[126] big@[???]
                       Unresolved local var: int e2@[???]
                       Unresolved local var: char[22] buf@[???]
                       Unresolved local var: char[12] ebuf0@[???]
                       Unresolved local var: char * ebuf@[???]
                       Unresolved local var: int pl@[???]
                       Unresolved local var: char * prefix@[???]
                       Unresolved local var: uint32_t * a@[???]
                       Unresolved local var: uint32_t * r@[???]
                       Unresolved local var: uint32_t * z@[???]
                       Unresolved local var: uint32_t * d@[???]
                       Unresolved local var: int i@[???]
                       Unresolved local var: int e@[???]
                       Unresolved local var: int j@[???]
                       Unresolved local var: char * estr@[???]
                       Unresolved local var: char * s@[???]
                       Unresolved local var: int l@[???] */
  pbVar3 = local_29e;
  lVar40 = 0;
  dVar53 = 4503601774854144.0;
  dVar52 = 0.0;
  dVar51 = 268435456.0;
  dVar50 = 8.0;
  dVar49 = 2147483648.0;
  dVar48 = 4503599627370496.0;
  dVar47 = 2.220446049250313e-16;
  dVar46 = 0.5;
  bVar5 = false;
LAB_00023e3c:
  uVar36 = 0;
LAB_00023e40:
  uVar37 = uVar39;
  if (0x7fffffff - (int)lVar40 < (int)uVar36) goto LAB_000259a8;
  uVar28 = *(uchar *)uVar37;
  lVar40 = uVar36 + lVar40;
  iVar17 = (int)lVar40;
  if (uVar28 != '\0') {
    uVar36 = uVar37;
    while (uVar39 = uVar36, uVar28 != '\0') {
      if (uVar28 == '%') {
        lVar8 = uVar36 - 1;
        goto LAB_00023e90;
      }
      uVar28 = *(uchar *)((int)uVar36 + 1);
      uVar36 = uVar36 + 1;
    }
    goto LAB_00023eb8;
  }
  if (!(bool)(bVar43 >> 1 & 1)) {
    return iVar17;
  }
  if (!bVar5) {
    return 0;
  }
  iVar17 = 9;
  uVar16 = 1;
  iVar29 = 0;
  piVar14 = nl_type;
  while( true ) {
    nl_arg = nl_arg + 1;
    piVar14 = piVar14 + 1;
    if (*piVar14 == 0) break;
    pop_arg(nl_arg,*piVar14,ap);
    iVar17 = iVar17 + -1;
    uVar16 = uVar16 + 1;
    iVar29 = iVar29 + 1;
    if (iVar17 == 0) {
      return 1;
    }
  }
  if (9 < uVar16) {
    return 1;
  }
  iVar17 = 9 - iVar29;
  piVar14 = nl_type + iVar29;
  while (piVar14 = piVar14 + 1, *piVar14 == 0) {
    iVar17 = iVar17 + -1;
    if (iVar17 == 0) {
      return 1;
    }
  }
LAB_00025ae4:
  iVar29 = 0x16;
LAB_000259ac:
  piVar14 = __errno_location();
  *piVar14 = iVar29;
  return -1;
  while( true ) {
    uVar39 = lVar8 + 3;
    uVar36 = uVar36 + 1;
    lVar8 = lVar8 + 2;
    if (*(char *)uVar39 != '%') break;
LAB_00023e90:
    if (*(char *)(lVar8 + 2) != '%') break;
  }
LAB_00023eb8:
  uVar36 = uVar36 - uVar37;
  if ((int)(0x7fffffffU - iVar17) < (int)(size_t)uVar36) goto LAB_000259a8;
  if ((!(bool)(bVar43 >> 1 & 1)) && ((f->flags & 0x20) == 0)) {
    __fwritex((uchar *)uVar37,(size_t)uVar36,(FILE *)f);
  }
  if ((uVar36 & 0xffffffff) != 0) goto LAB_00023e40;
  lVar8 = uVar39 + 1;
  uVar19 = (ulonglong)*(byte *)lVar8;
  uVar24 = uVar19 - 0x30;
  uVar36 = 0xffffffffffffffff;
  if (((uVar24 & 0xffffffff) < 10) && (*(char *)((int)uVar39 + 2) == '$')) {
    lVar8 = uVar39 + 3;
    uVar19 = (ulonglong)*(byte *)lVar8;
    bVar5 = true;
    uVar36 = uVar24;
  }
  uVar24 = 0;
  if ((uVar19 - 0x20 & 0xffffffff) < 0x20) {
    uVar16 = (uint)(uVar19 - 0x20);
    while (uVar16 = 1 << (uVar16 & 0x3f), (uVar16 & 0x12889) != 0) {
      lVar8 = lVar8 + 1;
      uVar19 = (ulonglong)*(byte *)lVar8;
      uVar24 = uVar16 | uVar24;
      if (0x1f < (uVar19 - 0x20 & 0xffffffff)) break;
      uVar16 = (uint)(uVar19 - 0x20);
    }
  }
  if (uVar19 == 0x2a) {
    lVar20 = lVar8 + 1;
    bVar42 = *(byte *)lVar20;
    if ((bVar42 - 0x30 < 10) && (*(char *)((int)lVar8 + 2) == '$')) {
      if ((bool)(bVar43 >> 1 & 1)) {
        nl_type[bVar42 - 0x30] = 10;
        uVar38 = 0;
      }
      else {
        uVar38 = (ulonglong)*(uint *)((int)nl_arg + (uint)bVar42 * 8 + -0x17c);
      }
      lVar20 = lVar8 + 3;
      bVar5 = true;
    }
    else {
      if (bVar5) goto LAB_00025ae4;
      if ((bool)(bVar43 >> 1 & 1)) {
        bVar5 = false;
        uVar38 = 0;
        lVar8 = lVar20;
        goto LAB_000240a0;
      }
      bVar42 = (*ap)[0].gpr;
      if (bVar42 < 8) {
        uVar28 = bVar42 + 1;
        puVar21 = (uint *)((int)(*ap)[0].reg_save_area + (bVar42 & 0x3f) * 4);
      }
      else {
        puVar21 = (*ap)[0].overflow_arg_area;
        (*ap)[0].overflow_arg_area = puVar21 + 1;
        uVar28 = '\b';
      }
      (*ap)[0].gpr = uVar28;
      uVar38 = (ulonglong)*puVar21;
      bVar5 = false;
    }
    lVar8 = lVar20;
    if ((int)uVar38 < 0) {
      uVar24 = uVar24 | 0x2000;
      uVar38 = -uVar38;
    }
  }
  else {
                    /* Unresolved local var: int i@[???] */
    uVar19 = uVar19 - 0x30;
    uVar38 = 0;
    if ((uVar19 & 0xffffffff) < 10) {
      do {
        while (0xccccccc < (uVar38 & 0xffffffff)) {
          lVar8 = lVar8 + 1;
          uVar38 = 0xffffffffffffffff;
          uVar19 = (ulonglong)*(byte *)lVar8 - 0x30;
          if (9 < (uVar19 & 0xffffffff)) goto LAB_000259a8;
        }
        uVar39 = uVar38 * 10;
        bVar2 = ((uVar39 ^ 0x7fffffff) & 0xffffffff) < (uVar19 & 0xffffffff);
        uVar38 = 0xffffffffffffffff;
        if (!bVar2) {
          uVar38 = uVar39 + uVar19;
        }
        lVar8 = lVar8 + 1;
        uVar19 = (ulonglong)*(byte *)lVar8 - 0x30;
      } while ((uVar19 & 0xffffffff) < 10);
      if (bVar2) goto LAB_000259a8;
    }
  }
LAB_000240a0:
  uVar19 = 0xffffffffffffffff;
  if (*(char *)lVar8 == '.') {
    lVar20 = lVar8 + 1;
    if ((ulonglong)*(byte *)lVar20 == 0x2a) {
      lVar20 = lVar8 + 2;
      bVar42 = *(byte *)lVar20;
      if ((bVar42 - 0x30 < 10) && (((char *)lVar8)[3] == '$')) {
        if ((bool)(bVar43 >> 1 & 1)) {
          nl_type[bVar42 - 0x30] = 10;
          uVar19 = 0;
        }
        else {
          uVar19 = (ulonglong)*(uint *)((int)nl_arg + (uint)bVar42 * 8 + -0x17c);
        }
        lVar20 = lVar8 + 4;
      }
      else {
        if (bVar5) goto LAB_00025ae4;
        if ((bool)(bVar43 >> 1 & 1)) {
          uVar19 = 0;
        }
        else {
          bVar42 = (*ap)[0].gpr;
          if (bVar42 < 8) {
            uVar28 = bVar42 + 1;
            puVar21 = (uint *)((int)(*ap)[0].reg_save_area + (bVar42 & 0x3f) * 4);
          }
          else {
            puVar21 = (*ap)[0].overflow_arg_area;
            (*ap)[0].overflow_arg_area = puVar21 + 1;
            uVar28 = '\b';
          }
          (*ap)[0].gpr = uVar28;
          uVar19 = (ulonglong)*puVar21;
        }
      }
      uVar32 = (~uVar19 & 0xffffffff) >> 0x1f;
      lVar8 = lVar20;
    }
    else {
                    /* Unresolved local var: int i@[???] */
      uVar39 = (ulonglong)*(byte *)lVar20 - 0x30;
      uVar32 = 1;
      uVar19 = 0;
      lVar8 = lVar20;
      if ((uVar39 & 0xffffffff) < 10) {
        uVar19 = 0;
        do {
          uVar25 = 0xffffffffffffffff;
          if (((uVar19 & 0xffffffff) < 0xccccccd) &&
             ((uVar39 & 0xffffffff) <= ((uVar19 * 10 ^ 0x7fffffff) & 0xffffffff))) {
            uVar25 = uVar19 * 10 + uVar39;
          }
          uVar19 = uVar25;
          iVar29 = (int)lVar8;
          lVar8 = lVar8 + 1;
          uVar39 = (ulonglong)*(byte *)(iVar29 + 1) - 0x30;
        } while ((uVar39 & 0xffffffff) < 10);
      }
    }
  }
  else {
    uVar32 = 0;
  }
  lVar8 = lVar8 + -1;
  uVar16 = 0;
  do {
    uVar34 = uVar16;
    lVar20 = lVar8;
    lVar8 = lVar20 + 1;
    pbVar35 = (byte *)lVar8;
    bVar42 = *pbVar35;
    iVar29 = 0x16;
    if ((byte)(bVar42 + 0x85) < 0xc6) goto LAB_000259ac;
    bVar42 = (&DAT_000101dd)[uVar34 * 0x3a + (uint)bVar42];
    uVar16 = (uint)bVar42;
  } while ((uVar16 - 1 & 0xff) < 8);
  uVar39 = lVar20 + 2;
  if (uVar16 == 0x1b) {
    if (-1 < (int)uVar36) goto LAB_000259ac;
    uVar36 = 0;
    if ((bool)(bVar43 >> 1 & 1)) goto LAB_00023e40;
  }
  else {
    if (uVar16 == 0) goto LAB_000259ac;
    if ((int)uVar36 < 0) {
      if ((bool)(bVar43 >> 1 & 1)) {
        return 0;
      }
      pop_arg(&local_2b8,(uint)bVar42,ap);
    }
    else {
      if ((bool)(bVar43 >> 1 & 1)) goto LAB_0002599c;
      puVar4 = (undefined4 *)((int)&nl_arg->i + (int)((uVar36 & 0xffffffff) << 3));
      local_2b8.p = (void *)*puVar4;
      local_2b8.i._4_4_ = puVar4[1];
    }
  }
  if ((f->flags & 0x20) != 0) {
    return -1;
  }
  uVar36 = (ulonglong)*pbVar35;
  if ((uVar36 & 0xf) == 3) {
    uVar25 = uVar36 & 0xd3;
  }
  else {
    uVar25 = uVar36;
  }
  if (uVar34 == 0) {
    uVar25 = uVar36;
  }
  uVar16 = (uint)(uVar24 & 0xfffffffffffeffff);
  if ((uVar24 & 0x2000) != 0) {
    uVar24 = uVar24 & 0xfffffffffffeffff;
  }
  uVar26 = (uint)uVar25;
  iVar29 = (int)uVar19;
  w = (int)uVar38;
  fl = (uint)uVar24;
  uVar36 = uVar38;
  if (uVar26 < 0x65) {
    if (uVar26 < 0x53) {
      if (((uVar25 - 0x45 & 0xffffffff) < 3) || (uVar25 == 0x41)) {
LAB_000243fc:
        if ((uVar32 & (uVar19 & 0xffffffff) >> 0x1f) != 0) goto LAB_000259a8;
        dVar44 = (double)CONCAT44(local_2b8.p,local_2b8.i._4_4_);
        local_288[0] = 0;
        if ((int)local_2b8.p < 0) {
          dVar44 = -dVar44;
          s = "-0X+0X 0X-0x+0x 0x";
LAB_000244d0:
          uVar37 = 1;
          uVar34 = 0;
        }
        else {
          if ((uVar24 & 0x800) != 0) {
            s = "+0X 0X-0x+0x 0x";
            goto LAB_000244d0;
          }
          uVar37 = uVar24 & 1;
          if (uVar37 == 0) {
            s = "0X+0X 0X-0x+0x 0x";
          }
          else {
            s = " 0X-0x+0x 0x";
          }
          uVar34 = (uint)uVar37 ^ 1;
        }
        local_2f0 = (uint)((ulonglong)dVar44 >> 0x20);
        bVar2 = (local_2f0 & 0x7fffffff) < 0x7ff00000;
        iStack_2ec = SUB84(dVar44,0);
        if ((local_2f0 & 0x7fffffff) == 0x7ff00000) {
          bVar2 = iStack_2ec == 0;
        }
        sVar13 = (size_t)uVar37;
        if (!(bool)((iStack_2ec != 0 || local_2f0 != 0x7ff00000) & bVar2)) {
                    /* Unresolved local var: char * s@[???] */
          if ((uVar25 & 0x20) == 0) {
            puVar11 = "INF";
          }
          else {
            puVar11 = "inf";
          }
          uVar19 = uVar37 + 3;
          pad(f,' ',w,(int)uVar19,uVar16);
          uVar16 = f->flags;
          if ((uVar16 & 0x20) == 0) {
            __fwritex(s,sVar13,(FILE *)f);
            uVar16 = f->flags;
          }
          if ((uVar16 & 0x20) == 0) {
            __fwritex(puVar11,3,(FILE *)f);
          }
          pad(f,' ',w,(int)uVar19,fl ^ 0x2000);
          if (uVar19 < (uVar38 & 0xffffffff)) goto LAB_000258f4;
LAB_0002511c:
          uVar36 = uVar19;
          goto LAB_000258f4;
        }
        frexp(in_stack_fffffc28,(c_int *)local_288);
        dVar44 = dVar44 * (4503601774854146.0 - dVar53);
        if (dVar44 == dVar52) {
          if ((uVar26 | 0x20) == 0x61) goto LAB_00024608;
          uVar37 = 6;
          if (-1 < iVar29) {
            uVar37 = uVar19;
          }
          local_3b0 = (uint)uVar37;
          uVar38 = (ulonglong)local_288[0];
        }
        else {
          uVar38 = (ulonglong)local_288[0];
          local_288[0] = local_288[0] - 1;
          if ((uVar26 | 0x20) == 0x61) {
LAB_00024608:
                    /* Unresolved local var: longdouble round@[???]
                       Unresolved local var: int re@[???] */
            if ((uVar19 & 0xffffffff) < 0xc) {
              lVar8 = 0xc - uVar19;
              dVar45 = dVar50 * (4503601774854146.0 - dVar53);
              do {
                dVar45 = dVar45 * (4.50360177485416e+15 - dVar53);
                lVar8 = lVar8 + -1;
              } while (lVar8 != 0);
              if (s[(int)(uVar26 << 0x1a | uVar26 >> 6) >> 0x1f & 9] == '-') {
                dVar44 = -((-dVar44 - dVar45) + dVar45);
              }
              else {
                dVar44 = (dVar44 + dVar45) - dVar45;
              }
            }
                    /* Unresolved local var: unsigned long y@[???] */
            if ((ulonglong)local_288[0] == 0) {
              uVar38 = ZEXT48(&local_29f);
              local_29f = 0x30;
            }
            else {
              uVar38 = ZEXT48(local_29e);
              uVar32 = ((ulonglong)local_288[0] ^ (longlong)((int)local_288[0] >> 0x1f)) -
                       (longlong)((int)local_288[0] >> 0x1f);
              do {
                uVar7 = (uVar32 & 0xffffffff) / 10;
                uVar15 = uVar32 & 0xffffffff;
                uVar38 = uVar38 - 1;
                *(byte *)uVar38 = (char)uVar32 + (char)uVar7 * -10 | 0x30;
                uVar32 = uVar7;
              } while (9 < uVar15);
            }
            uVar18 = 0x2d;
            if (-1 < (int)local_288[0]) {
              uVar18 = 0x2b;
            }
            puVar11 = (uchar *)(uVar38 - 2);
            *puVar11 = (byte)uVar25 + 0xf;
            *(undefined1 *)((int)uVar38 + -1) = uVar18;
            lVar8 = uVar6 - 0x29e;
            do {
                    /* Unresolved local var: int x@[???] */
              *(byte *)lVar8 =
                   "0123456789ABCDEF-0X+0X 0X-0x+0x 0x"[(int)dVar44] | (byte)uVar25 & 0x20;
              lVar20 = lVar8 + 1;
              dVar44 = (4.50360177485416e+15 - dVar53) *
                       (dVar44 - ((double)CONCAT44(0x43300000,(int)dVar44 ^ 0x80000000) - dVar53));
              if (((lVar20 - (uVar6 - 0x29e) & 0xffffffff) == 1) &&
                 ((uVar24 >> 3 & 1 | (ulonglong)(0 < iVar29) | (ulonglong)(dVar44 == dVar52) ^ 1) ==
                  1)) {
                lVar20 = lVar8 + 2;
                ((byte *)lVar8)[1] = 0x2e;
              }
              lVar8 = lVar20;
            } while (dVar44 != dVar52);
            lVar33 = ZEXT48(local_29e) - (uVar38 - 2);
            lVar8 = lVar33 + (uVar37 | 2);
            if (0x7ffffffd - (int)lVar8 < iVar29) goto LAB_000259a8;
            lVar20 = lVar20 - (uVar6 - 0x29e);
            sVar13 = (size_t)lVar20;
            if ((int)(sVar13 - 2) < iVar29) {
              lVar41 = uVar19 + 2;
            }
            else {
              lVar41 = lVar20;
            }
            if ((uVar19 & 0xffffffff) == 0) {
              lVar41 = lVar20;
            }
            uVar19 = lVar41 + lVar8;
            iVar17 = (int)uVar19;
            pad(f,' ',w,iVar17,fl);
            if ((f->flags & 0x20) == 0) {
              __fwritex(s + ((int)(uVar26 << 0x1a | uVar26 >> 6) >> 0x1f & 9),(size_t)(uVar37 | 2),
                        (FILE *)f);
            }
            pad(f,'0',w,iVar17,fl ^ 0x10000);
            if ((f->flags & 0x20) == 0) {
              __fwritex(local_29e,sVar13,(FILE *)f);
            }
            pad(f,'0',(int)lVar41 - sVar13,0,0);
            if ((f->flags & 0x20) == 0) {
              __fwritex(puVar11,(size_t)lVar33,(FILE *)f);
            }
            pad(f,' ',w,iVar17,fl ^ 0x2000);
            if (iVar17 < w) goto LAB_000258f4;
            goto LAB_0002511c;
          }
          uVar37 = 6;
          if (-1 < iVar29) {
            uVar37 = uVar19;
          }
          local_3b0 = (uint)uVar37;
          dVar44 = dVar44 * dVar51;
          uVar38 = uVar38 - 0x1d;
          local_288[0] = (uint)uVar38;
        }
        local_3b4 = (byte *)(uVar26 | 0x20);
        iVar17 = (int)uVar38;
        bVar42 = (iVar17 < 0) << 3;
        lVar8 = 0;
        if (iVar17 >= 0) {
          lVar8 = 0x120;
        }
        uVar37 = (uVar6 - 0x284) + lVar8;
        lVar8 = ZEXT48(local_288) + lVar8;
        do {
          lVar20 = lVar8;
          dVar45 = dVar52;
          if (dVar49 <= dVar44) {
            dVar45 = dVar49;
          }
          uVar16 = 0;
          if (dVar49 <= dVar44) {
            uVar16 = 0x80000000;
          }
          uVar16 = (int)(dVar44 - dVar45) ^ uVar16;
          lVar8 = lVar20 + 4;
          *(uint *)lVar8 = uVar16;
          dVar44 = (4503602774854144.0 - dVar53) *
                   (dVar44 - ((double)CONCAT44(0x43300000,uVar16) - dVar48));
        } while (dVar44 != dVar52);
        uVar32 = lVar20 + 8;
        uVar19 = uVar37;
        if (0 < iVar17) {
          do {
                    /* Unresolved local var: uint32_t carry@[???]
                       Unresolved local var: int sh@[???] */
            if (0x1c < (uVar38 & 0xffffffff)) {
              uVar38 = 0x1d;
            }
            uVar15 = uVar32;
            if ((uVar19 & 0xffffffff) <= (uVar32 - 4 & 0xffffffff)) {
              uVar7 = 0;
              do {
                    /* Unresolved local var: uint64_t x@[???] */
                piVar14 = (int *)(uVar32 - 4);
                iVar17 = *piVar14;
                iVar29 = (int)uVar7;
                uVar54 = __udivdi3((u64)in_stack_fffffc28,in_stack_fffffc30);
                uVar7 = uVar54 & 0xffffffff;
                uVar9 = uVar32 - 8;
                *piVar14 = (iVar17 << ((uint)uVar38 & 0x3f)) + iVar29 + (int)uVar54 * -1000000000;
                uVar32 = uVar32 - 4;
              } while ((uVar19 & 0xffffffff) <= (uVar9 & 0xffffffff));
              if ((uVar54 & 0xffffffff) != 0) {
                uVar19 = uVar19 - 4;
                *(int *)uVar19 = (int)uVar54;
              }
            }
            do {
              uVar32 = uVar15;
              if ((uVar32 & 0xffffffff) <= (uVar19 & 0xffffffff)) break;
              uVar15 = uVar32 - 4;
            } while (*(int *)((int)uVar32 + -4) == 0);
            uVar38 = local_288[0] - uVar38;
            local_288[0] = (uint)uVar38;
          } while (0 < (longlong)uVar38);
        }
        if ((int)uVar38 < 0) {
          do {
                    /* Unresolved local var: uint32_t carry@[???]
                       Unresolved local var: int sh@[???]
                       Unresolved local var: int need@[???]
                       Unresolved local var: uint32_t * b@[???] */
            uVar38 = -uVar38;
            if (8 < (uVar38 & 0xffffffff)) {
              uVar38 = 9;
            }
            if ((uVar19 & 0xffffffff) < (uVar32 & 0xffffffff)) {
              uVar16 = (uint)uVar38;
              iVar17 = 0;
              lVar8 = uVar19 - 4;
              do {
                    /* Unresolved local var: uint32_t rm@[???] */
                puVar21 = (uint *)(lVar8 + 4);
                uVar26 = *puVar21;
                uVar15 = lVar8 + 8;
                *puVar21 = (uVar26 >> (uVar16 & 0x3f)) + iVar17;
                iVar17 = (uVar26 & ~(-1 << (uVar16 & 0x3f))) * (1000000000U >> (uVar16 & 0x3f));
                lVar8 = lVar8 + 4;
              } while ((uVar15 & 0xffffffff) < (uVar32 & 0xffffffff));
              uVar15 = (ulonglong)LZCOUNT(*(undefined4 *)uVar19) >> 3 & 4;
              if (iVar17 != 0) {
                *(int *)uVar32 = iVar17;
                uVar32 = uVar32 + 4;
              }
            }
            else {
              uVar15 = (ulonglong)LZCOUNT(*(undefined4 *)uVar19) >> 3 & 4;
            }
            uVar19 = uVar19 + uVar15;
            uVar15 = uVar37;
            if (local_3b4 != (byte *)0x66) {
              uVar15 = uVar19;
            }
            if ((int)((local_3b0 + 0x19) / 9 + 1) < (int)uVar32 - (int)uVar15 >> 2) {
              uVar32 = uVar15 + ((ulonglong)(local_3b0 + 0x19) * 0x38e38e39 >> 0x20 & 0x7ffffffe) *
                                2 + 4;
            }
            uVar38 = local_288[0] + uVar38;
            local_288[0] = (uint)uVar38;
          } while ((longlong)uVar38 < 0);
        }
        uVar38 = 0;
        iVar17 = (int)uVar37;
        if ((uVar19 & 0xffffffff) < (uVar32 & 0xffffffff)) {
          uVar16 = *(uint *)uVar19;
          uVar38 = (longlong)(iVar17 - (int)(uint *)uVar19 >> 2) * 9;
          if (9 < uVar16) {
            uVar26 = 10;
            do {
              uVar26 = uVar26 * 10;
              uVar38 = uVar38 + 1;
            } while (uVar26 <= uVar16);
          }
        }
        uVar15 = 0;
        if (local_3b4 != (byte *)0x66) {
          uVar15 = uVar38;
        }
        lVar8 = (local_3b0 - uVar15) -
                (ulonglong)((ulonglong)local_3b0 != 0 && local_3b4 == (byte *)0x67);
        if ((int)lVar8 < ((int)((uint)uVar32 - iVar17) >> 2) * 9 + -9) {
          lVar20 = -0xffc;
                    /* Unresolved local var: uint32_t x@[???] */
          if (!(bool)(bVar42 >> 3 & 1)) {
            lVar20 = -0xedc;
          }
          lVar8 = lVar8 + 0x2400;
          iVar29 = (int)lVar8;
          uVar15 = (longlong)(iVar29 / 9 + (iVar29 >> 0x1f)) -
                   ((longlong)iVar29 * 0x38e38e39 >> 0x3f);
          uVar7 = 10;
          if (iVar29 + (int)uVar15 * -9 < 8) {
            lVar8 = (uVar15 * 9 - lVar8) + 8;
            uVar7 = 10;
            do {
              uVar7 = uVar7 * 10;
              lVar8 = lVar8 + -1;
            } while (lVar8 != 0);
          }
          lVar8 = (uVar15 & 0x3fffffff) * 4;
          uVar15 = (uVar6 - 0x284 & 0xffffffff) + lVar20 + lVar8;
          puVar21 = (uint *)uVar15;
          uVar9 = (ulonglong)*puVar21;
                    /* Unresolved local var: longdouble round@[???]
                       Unresolved local var: longdouble small@[???] */
          uVar31 = uVar9 / (uVar7 & 0xffffffff);
          uVar30 = uVar9 - (longlong)(int)uVar31 * (longlong)(int)uVar7;
          if ((uVar30 != 0) || ((uVar15 + 4 & 0xffffffff) != (uVar32 & 0xffffffff))) {
            dVar44 = (4503601774854146.0 - dVar53) / dVar47;
            if (((uVar31 & 1) != 0) ||
               ((((uVar7 & 0xffffffff) == 1000000000 &&
                 ((uVar19 & 0xffffffff) < (uVar15 & 0xffffffff))) &&
                ((*(byte *)((int)puVar21 + -1) & 1) != 0)))) {
              dVar44 = dVar44 + (4503601774854146.0 - dVar53);
            }
            uVar31 = (uVar7 & 0xffffffff) >> 1;
            dVar45 = dVar46;
            if (uVar31 <= (uVar30 & 0xffffffff)) {
              dVar45 = *(double *)
                        (&DAT_000101c8 +
                        ((uint)((ulonglong)
                                LZCOUNT((uint)uVar30 ^ (uint)uVar31 |
                                        (uint)(uVar15 + 4) ^ (uint)uVar32) >> 2) & 8));
            }
            if ((uVar34 == 0) && (*s == '-')) {
              dVar44 = dVar44 * (4503601774854143.0 - dVar53);
              dVar45 = dVar45 * (4503601774854143.0 - dVar53);
            }
            *puVar21 = (uint)(uVar9 - uVar30);
            if (dVar44 + dVar45 != dVar44) {
              uVar7 = (uVar9 - uVar30) + uVar7;
              *puVar21 = (uint)uVar7;
              if (999999999 < (uVar7 & 0xffffffff)) {
                lVar8 = ZEXT48(auStack_280) + lVar20 + lVar8;
                do {
                  *(undefined4 *)(lVar8 + -4) = 0;
                  uVar15 = lVar8 - 8;
                  if ((uVar15 & 0xffffffff) < (uVar19 & 0xffffffff)) {
                    uVar19 = uVar19 - 4;
                    *(undefined4 *)uVar19 = 0;
                  }
                  uVar16 = *(int *)((int)lVar8 + -8) + 1;
                  *(uint *)((int)lVar8 + -8) = uVar16;
                  lVar8 = lVar8 + -4;
                } while (999999999 < uVar16);
              }
              uVar16 = *(uint *)uVar19;
              uVar38 = (longlong)(iVar17 - (int)(uint *)uVar19 >> 2) * 9;
              if (9 < uVar16) {
                uVar34 = 10;
                do {
                  uVar34 = uVar34 * 10;
                  uVar38 = uVar38 + 1;
                } while (uVar34 <= uVar16);
              }
            }
          }
          uVar7 = uVar15 + 4;
          if ((uVar32 & 0xffffffff) <= (uVar15 + 4 & 0xffffffff)) {
            uVar7 = uVar32;
          }
          uVar32 = uVar7;
        }
        do {
          uVar15 = uVar32;
          bVar2 = (uVar19 & 0xffffffff) < (uVar15 & 0xffffffff);
          local_3ac = (uchar *)uVar15;
          if (!bVar2) break;
          uVar32 = uVar15 - 4;
        } while (*(int *)((int)local_3ac - 4) == 0);
        uVar16 = (uint)uVar38;
        if (local_3b4 == (byte *)0x67) {
          if (local_3b0 == 0) {
            local_3b0 = 1;
          }
          uVar32 = (ulonglong)(-5 < (int)uVar16 && (int)uVar16 < (int)local_3b0);
          if (uVar32 == 0) {
            uVar34 = 0xffffffff;
          }
          else {
            uVar34 = ~uVar16;
          }
          uVar25 = (uVar25 + uVar32) - 2;
          uVar24 = uVar24 & 8;
          local_3b0 = uVar34 + local_3b0;
          if (uVar24 == 0) {
            uVar34 = 0xfffffff7;
            if (bVar2) {
              uVar26 = *(uint *)((int)local_3ac - 4);
              if (((ulonglong)uVar26 != 0) &&
                 (uVar34 = 0,
                 (((longlong)(int)uVar26 * -0x33333333 & 1U) << 0x1f |
                 ((longlong)(int)uVar26 * -0x33333333 & 0xffffffffU) >> 1) < 0x1999999a)) {
                uVar27 = 10;
                uVar34 = 0xffffffff;
                do {
                  uVar27 = uVar27 * 10;
                  uVar34 = uVar34 + 1;
                } while ((ulonglong)uVar26 ==
                         (longlong)(int)(uVar26 / uVar27) * (longlong)(int)uVar27);
                uVar34 = ~uVar34;
              }
            }
            iVar17 = ((int)local_3ac - iVar17 >> 2) * 9;
            if ((uVar25 & 0xffffffdf) != 0x46) {
              iVar17 = uVar16 + iVar17;
            }
            uVar34 = (iVar17 + uVar34) - 9;
            uVar34 = uVar34 & ~((int)uVar34 >> 0x1f);
            if ((int)uVar34 <= (int)local_3b0) {
              local_3b0 = uVar34;
            }
            uVar24 = 0;
          }
        }
        else {
          uVar24 = uVar24 & 8;
        }
        if (local_3b0 != 0 || uVar24 != 0) {
          iVar17 = 0x7ffffffd;
        }
        else {
          iVar17 = 0x7ffffffe;
        }
        if ((int)local_3b0 <= iVar17) {
          bVar1 = (uVar25 & 0xffffffdf) == 0x46;
          bVar42 = bVar1 << 1;
          iVar17 = (local_3b0 - (local_3b0 == 0 && uVar24 == 0)) + 2;
          uVar34 = (int)uVar16 >> 0x1f;
          if (bVar1) {
            if (0x7fffffff - iVar17 < (int)uVar16) goto LAB_000259a8;
            uVar16 = uVar16 & ~uVar34;
          }
          else {
                    /* Unresolved local var: unsigned long y@[???] */
            pbVar35 = local_29e;
            if ((uVar38 & 0xffffffff) != 0) {
              uVar38 = (uVar38 ^ (longlong)(int)uVar34) - (longlong)(int)uVar34;
              do {
                uVar7 = (uVar38 & 0xffffffff) / 10;
                uVar32 = uVar38 & 0xffffffff;
                pbVar35 = pbVar35 + -1;
                *pbVar35 = (char)uVar38 + (char)uVar7 * -10 | 0x30;
                uVar38 = uVar7;
              } while (9 < uVar32);
            }
            if ((int)local_29e - (int)pbVar35 < 2) {
              pbVar22 = local_29e + (1 - (int)pbVar35);
              if ((int)pbVar22 < 3) {
                pbVar22 = (byte *)0x2;
              }
              pbVar22 = pbVar35 + (int)(pbVar22 + (-0xc - (int)auStack_2aa));
              do {
                pbVar35 = pbVar35 + -1;
                *pbVar35 = 0x30;
                pbVar22 = pbVar22 + -1;
              } while (pbVar22 != (byte *)0x0);
            }
            bVar23 = 0x2d;
            if (-1 < (int)uVar16) {
              bVar23 = 0x2b;
            }
            local_3b4 = pbVar35 + -2;
            *local_3b4 = (byte)uVar25;
            uVar16 = (int)local_29e - (int)local_3b4;
            pbVar35[-1] = bVar23;
            if (0x7fffffff - iVar17 < (int)uVar16) goto LAB_000259a8;
          }
          if ((int)(uVar16 + iVar17) <= (int)(sVar13 ^ 0x7fffffff)) {
            uVar16 = uVar16 + iVar17 + sVar13;
            pad(f,' ',w,uVar16,fl);
            if ((f->flags & 0x20) == 0) {
              __fwritex(s,sVar13,(FILE *)f);
            }
            pad(f,'0',w,uVar16,fl ^ 0x10000);
            uVar38 = ZEXT48(auStack_295);
            if ((bool)(bVar42 >> 1 & 1)) {
              uVar32 = uVar37;
              if ((uVar19 & 0xffffffff) <= (uVar37 & 0xffffffff)) {
                uVar32 = uVar19;
              }
              uVar19 = uVar32;
              do {
                    /* Unresolved local var: char * s@[???] */
                bVar2 = (uVar19 & 0xffffffff) == (uVar32 & 0xffffffff);
                    /* Unresolved local var: unsigned long y@[???] */
                if ((ulonglong)*(uint *)uVar19 == 0) {
                  uVar25 = uVar38;
                  if (bVar2) {
LAB_00025484:
                    uVar25 = ZEXT48(&local_296);
                    local_296 = 0x30;
                  }
                  else {
LAB_00025454:
                    uVar7 = ZEXT48(pbVar3);
                    if ((uVar25 - 1 & 0xffffffff) <= ZEXT48(pbVar3)) {
                      uVar7 = uVar25 - 1;
                    }
                    lVar8 = uVar25 - uVar7;
                    do {
                      uVar25 = uVar25 - 1;
                      *(undefined1 *)uVar25 = 0x30;
                      lVar8 = lVar8 + -1;
                    } while (lVar8 != 0);
                  }
                }
                else {
                  uVar7 = (ulonglong)*(uint *)uVar19;
                  uVar25 = uVar38;
                  uVar9 = 8;
                  do {
                    uVar30 = uVar9;
                    bVar1 = 9 < uVar7;
                    uVar25 = uVar25 - 1;
                    *(byte *)uVar25 = (char)uVar7 + (char)(uVar7 / 10) * -10 | 0x30;
                    uVar7 = uVar7 / 10;
                    uVar9 = uVar30 - 1;
                  } while (bVar1);
                  uVar25 = (uVar6 + uVar30 + 1) - 0x29f;
                  if (bVar2) {
                    if ((uVar30 & 0xffffffff) == 9) goto LAB_00025484;
                  }
                  else if (1 < (int)(uVar30 + 1)) goto LAB_00025454;
                }
                if ((f->flags & 0x20) == 0) {
                  __fwritex((uchar *)uVar25,(int)auStack_295 - (int)(uchar *)uVar25,(FILE *)f);
                }
                uVar19 = uVar19 + 4;
              } while ((uVar19 & 0xffffffff) <= (uVar37 & 0xffffffff));
              if ((local_3b0 != 0 || uVar24 != 0) && ((f->flags & 0x20) == 0)) {
                __fwritex((uchar *)".",1,(FILE *)f);
              }
              if ((0 < (int)local_3b0) &&
                 (uVar34 = local_3b0, (uVar19 & 0xffffffff) < (uVar15 & 0xffffffff))) {
                do {
                    /* Unresolved local var: char * s@[???] */
                    /* Unresolved local var: unsigned long y@[???] */
                  uVar37 = uVar38;
                  if ((ulonglong)*(uint *)uVar19 == 0) {
LAB_00025530:
                    uVar24 = ZEXT48(pbVar3);
                    if ((uVar37 - 1 & 0xffffffff) <= ZEXT48(pbVar3)) {
                      uVar24 = uVar37 - 1;
                    }
                    lVar8 = uVar37 - uVar24;
                    do {
                      uVar37 = uVar37 - 1;
                      *(undefined1 *)uVar37 = 0x30;
                      lVar8 = lVar8 + -1;
                    } while (lVar8 != 0);
                  }
                  else {
                    uVar24 = (ulonglong)*(uint *)uVar19;
                    do {
                      bVar2 = 9 < uVar24;
                      uVar37 = uVar37 - 1;
                      *(byte *)uVar37 = (char)uVar24 + (char)(uVar24 / 10) * -10 | 0x30;
                      uVar24 = uVar24 / 10;
                    } while (bVar2);
                    if ((uVar6 - 0x29e & 0xffffffff) < (uVar37 & 0xffffffff)) goto LAB_00025530;
                  }
                  if ((f->flags & 0x20) == 0) {
                    uVar26 = uVar34;
                    if (8 < uVar34) {
                      uVar26 = 9;
                    }
                    __fwritex((uchar *)uVar37,uVar26,(FILE *)f);
                  }
                  uVar19 = uVar19 + 4;
                  local_3b0 = uVar34 - 9;
                } while (((uVar19 & 0xffffffff) < (uVar15 & 0xffffffff)) &&
                        (bVar2 = 9 < (int)uVar34, uVar34 = local_3b0, bVar2));
              }
              pad(f,'0',local_3b0 + 9,9,0);
            }
            else {
              if (!bVar2) {
                local_3ac = (uchar *)((int)uVar19 + 4);
              }
              uVar37 = (ulonglong)local_3b0;
              if (-1 < (int)local_3b0) {
                uVar38 = uVar19;
                do {
                  uVar32 = ZEXT48(auStack_295);
                    /* Unresolved local var: char * s@[???] */
                    /* Unresolved local var: unsigned long y@[???] */
                  if ((ulonglong)*(uint *)uVar38 == 0) {
                    uVar32 = ZEXT48(&local_296);
                    local_296 = 0x30;
                  }
                  else {
                    uVar25 = (ulonglong)*(uint *)uVar38;
                    do {
                      bVar2 = 9 < uVar25;
                      uVar32 = uVar32 - 1;
                      *(byte *)uVar32 = (char)uVar25 + (char)(uVar25 / 10) * -10 | 0x30;
                      uVar25 = uVar25 / 10;
                    } while (bVar2);
                  }
                  if ((uVar38 & 0xffffffff) == (uVar19 & 0xffffffff)) {
                    if ((f->flags & 0x20) == 0) {
                      __fwritex((uchar *)uVar32,1,(FILE *)f);
                    }
                    uVar32 = uVar32 + 1;
                    if ((uVar37 != 0 || uVar24 != 0) && ((f->flags & 0x20) == 0)) {
                      __fwritex((uchar *)".",1,(FILE *)f);
                    }
                  }
                  else if ((uVar6 - 0x29e & 0xffffffff) < (uVar32 & 0xffffffff)) {
                    lVar8 = (uint)-(int)pbVar3 + uVar32;
                    do {
                      uVar32 = uVar32 - 1;
                      *(undefined1 *)uVar32 = 0x30;
                      lVar8 = lVar8 + -1;
                    } while (lVar8 != 0);
                  }
                  uVar25 = ZEXT48(auStack_295) - uVar32;
                  if ((f->flags & 0x20) == 0) {
                    uVar15 = uVar25;
                    if ((int)uVar37 <= (int)uVar25) {
                      uVar15 = uVar37;
                    }
                    __fwritex((uchar *)uVar32,(size_t)uVar15,(FILE *)f);
                  }
                  uVar38 = uVar38 + 4;
                  uVar37 = uVar37 - uVar25;
                } while (((uVar38 & 0xffffffff) < ZEXT48(local_3ac)) && (-1 < (int)uVar37));
              }
              pad(f,'0',(int)uVar37 + 0x12,0x12,0);
              if ((f->flags & 0x20) == 0) {
                __fwritex(local_3b4,(int)local_29e - (int)local_3b4,(FILE *)f);
              }
            }
            pad(f,' ',w,uVar16,fl ^ 0x2000);
            if (w <= (int)uVar16) {
              uVar36 = (ulonglong)uVar16;
            }
            goto LAB_000258f4;
          }
        }
        goto LAB_000259a8;
      }
      if (uVar25 != 0x43) goto LAB_000244ec;
      if (local_2b8.i._4_4_ != 0 || local_2b8.p != (int *)0x0) {
        local_2d8 = local_2b8.i._4_4_;
        local_2d4 = 0;
        uVar37 = uVar6 - 0x2d8;
        uVar19 = 0xffffffffffffffff;
        local_2b8.p = (void *)uVar37;
        goto LAB_0002482c;
      }
      local_2b9 = 0;
LAB_000252c8:
      local_3ac = "-+   0X0x";
      uVar36 = 0;
      uVar19 = 1;
      uVar37 = ZEXT48(&local_2b9);
    }
    else {
      if (uVar26 < 0x61) {
        if (uVar25 == 0x53) {
          if ((uVar19 & 0xffffffff) == 0) {
            uVar37 = 0;
            pad(f,' ',w,0,fl);
          }
          else {
            uVar37 = ZEXT48(local_2b8.p);
LAB_0002482c:
            lVar20 = uVar37 - 4;
            uVar37 = 0;
            lVar8 = lVar20;
            while( true ) {
              lVar8 = lVar8 + 4;
              if (*(wchar_t *)lVar8 == 0) break;
              uVar16 = wctomb((char *)auStack_2dc,*(wchar_t *)lVar8);
              if ((int)uVar16 < 0) {
                return -1;
              }
              if (((uVar19 - uVar37 & 0xffffffff) < (ulonglong)uVar16) ||
                 (uVar37 = uVar16 + uVar37, (uVar19 & 0xffffffff) <= (uVar37 & 0xffffffff))) break;
            }
            iVar17 = (int)uVar37;
            bVar42 = (0 < iVar17) << 2;
            iVar29 = 0x4b;
            if (iVar17 < 0) goto LAB_000259ac;
            pad(f,' ',w,iVar17,fl);
            if ((bool)(bVar42 >> 2 & 1)) {
              uVar16 = 0;
              do {
                lVar20 = lVar20 + 4;
                if (*(wchar_t *)lVar20 == 0) break;
                sVar13 = wctomb((char *)auStack_2dc,*(wchar_t *)lVar20);
                uVar16 = sVar13 + uVar16;
                bVar42 = ((ulonglong)uVar16 < (uVar37 & 0xffffffff)) << 3;
                if ((uVar37 & 0xffffffff) < (ulonglong)uVar16) break;
                if ((f->flags & 0x20) == 0) {
                  __fwritex(auStack_2dc,sVar13,(FILE *)f);
                }
              } while ((bool)(bVar42 >> 3 & 1));
            }
            else {
              uVar37 = 0;
            }
          }
          pad(f,' ',w,(int)uVar37,fl ^ 0x2000);
          if (w <= (int)uVar37) {
            uVar36 = uVar37;
          }
          goto LAB_000258f4;
        }
        if (uVar25 == 0x58) goto LAB_00024450;
      }
      else {
        if (uVar26 == 0x61) goto LAB_000243fc;
        if (uVar25 == 99) {
          local_2b9 = local_2b8.i._7_1_;
          goto LAB_000252c8;
        }
        if (uVar25 == 100) goto LAB_000243d4;
      }
LAB_000244ec:
      local_3ac = "-+   0X0x";
      uVar36 = 0;
      uVar16 = fl;
    }
LAB_00025814:
    uVar24 = ZEXT48(&local_2b8);
  }
  else if (uVar26 < 0x6e) {
    if ((uVar25 - 0x65 & 0xffffffff) < 3) goto LAB_000243fc;
    if (uVar25 != 0x69) {
      if (uVar25 != 0x6d) goto LAB_000244ec;
      piVar14 = __errno_location();
      pcVar10 = strerror(*piVar14);
      uVar37 = ZEXT48(pcVar10);
      goto LAB_00024758;
    }
LAB_000243d4:
    uVar15 = ZEXT48(local_2b8.p);
    uVar25 = (ulonglong)(uint)local_2b8.i._4_4_;
    if ((int)local_2b8.p < 0) {
      bVar2 = uVar25 != 0;
      uVar25 = -uVar25;
      uVar15 = -(bVar2 + uVar15);
      local_3ac = "-+   0X0x";
      uVar36 = 1;
      local_2b8.i._4_4_ = (undefined4)uVar25;
      local_2b8.p = (void *)uVar15;
    }
    else if ((uVar24 & 0x800) == 0) {
      uVar36 = uVar24 & 1;
      if (uVar36 == 0) {
        local_3ac = "-+   0X0x";
      }
      else {
        local_3ac = "   0X0x";
      }
    }
    else {
      local_3ac = "+   0X0x";
      uVar36 = 1;
    }
LAB_00025728:
    uVar37 = ZEXT48(&local_2b8);
                    /* Unresolved local var: unsigned long y@[???] */
    if ((uVar15 & 0xffffffff) != 0) {
      uVar37 = ZEXT48(&local_2b8);
      uVar24 = uVar25;
      do {
        uVar54 = __udivdi3((u64)in_stack_fffffc28,in_stack_fffffc30);
        uVar25 = uVar54 & 0xffffffff;
        uVar7 = uVar15 & 0xffffffff;
        uVar37 = uVar37 - 1;
        *(byte *)uVar37 = (char)uVar24 + (char)uVar25 * -10 | 0x30;
        uVar15 = uVar54 >> 0x20;
        uVar24 = uVar25;
      } while (4 < uVar7 >> 1);
    }
    uVar16 = fl;
    if ((uVar25 & 0xffffffff) != 0) {
      do {
        uVar15 = (uVar25 & 0xffffffff) / 10;
        uVar24 = uVar25 & 0xffffffff;
        uVar37 = uVar37 - 1;
        *(byte *)uVar37 = (char)uVar25 + (char)uVar15 * -10 | 0x30;
        uVar25 = uVar15;
      } while (9 < uVar24);
    }
LAB_000257b0:
    if ((uVar32 & (uVar19 & 0xffffffff) >> 0x1f) != 0) goto LAB_000259a8;
    if (uVar32 != 0) {
      uVar16 = uVar16 & 0xfffeffff;
    }
    if ((local_2b8.i._4_4_ != 0 || local_2b8.p != (int *)0x0) || ((uVar19 & 0xffffffff) != 0)) {
      uVar24 = (ZEXT48(&local_2b8) - uVar37) +
               ((ulonglong)(local_2b8.i._4_4_ != 0 || local_2b8.p != (int *)0x0) ^ 1);
      if ((int)uVar19 <= (int)uVar24) {
        uVar19 = uVar24;
      }
      goto LAB_00025814;
    }
    uVar24 = ZEXT48(&local_2b8);
    uVar19 = 0;
    uVar37 = uVar24;
  }
  else {
    if (uVar26 < 0x73) {
      if (uVar25 == 0x6e) {
        uVar36 = 0;
        if (uVar34 < 3) {
          if ((uVar34 == 0) || (uVar34 == 1)) goto LAB_0002591c;
          if (uVar34 != 2) goto LAB_00023e40;
        }
        else {
          if (uVar34 < 6) {
            if (uVar34 == 3) {
              *(short *)local_2b8.p = (short)lVar40;
            }
            else if (uVar34 == 4) {
              *(char *)local_2b8.p = (char)lVar40;
            }
            goto LAB_00023e40;
          }
          if (uVar34 == 6) {
LAB_0002591c:
            *(int *)local_2b8.p = iVar17;
            goto LAB_00023e40;
          }
          if (uVar34 != 7) goto LAB_00023e40;
        }
        *(int *)((int)local_2b8.p + 4) = iVar17;
        *(int *)local_2b8.p = iVar17 >> 0x1f;
        goto LAB_00023e40;
      }
      if (uVar25 == 0x6f) {
        uVar25 = (ulonglong)(uint)local_2b8.i._4_4_;
        uVar36 = ZEXT48(local_2b8.p);
        uVar37 = ZEXT48(&local_2b8);
        if (local_2b8.i._4_4_ != 0 || local_2b8.p != (int *)0x0) {
          uVar37 = ZEXT48(&local_2b8);
          do {
            bVar42 = (byte)uVar25;
            uVar25 = (uVar36 & 7) << 0x1d | uVar25 >> 3;
            uVar36 = uVar36 >> 3;
            uVar37 = uVar37 - 1;
            *(byte *)uVar37 = bVar42 & 7 | 0x30;
          } while (uVar25 != 0 || uVar36 != 0);
        }
        uVar36 = 0;
        local_3ac = "-+   0X0x";
        uVar16 = fl;
        if ((uVar24 & 8) != 0) {
          uVar24 = ((int)&local_2b8.i + 1) - uVar37;
          if (iVar29 <= (int)uVar24) {
            uVar19 = uVar24;
          }
        }
        goto LAB_000257b0;
      }
      if (uVar25 != 0x70) goto LAB_000244ec;
      if ((uVar19 & 0xffffffff) < 9) {
        uVar19 = 8;
      }
      uVar24 = uVar24 | 8;
      uVar25 = 0x78;
LAB_00024450:
      uVar16 = (uint)uVar24;
      uVar7 = (ulonglong)(uint)local_2b8.i._4_4_;
      uVar36 = 0;
      uVar15 = ZEXT48(local_2b8.p);
      local_3ac = "-+   0X0x";
      if (local_2b8.i._4_4_ == 0 && local_2b8.p == (int *)0x0) {
        uVar37 = ZEXT48(&local_2b8);
      }
      else {
        uVar37 = ZEXT48(&local_2b8);
        do {
          uVar34 = (uint)uVar7;
          uVar7 = (uVar15 & 0xf) << 0x1c | uVar7 >> 4;
          uVar15 = uVar15 >> 4;
          uVar37 = uVar37 - 1;
          *(byte *)uVar37 = "0123456789ABCDEF-0X+0X 0X-0x+0x 0x"[uVar34 & 0xf] | (byte)uVar25 & 0x20
          ;
        } while (uVar7 != 0 || uVar15 != 0);
        if ((uVar24 & 8) != 0) {
          local_3ac = &DAT_000101f1 + (int)(uVar25 >> 4);
          uVar36 = 2;
        }
      }
      goto LAB_000257b0;
    }
    if (uVar26 != 0x73) {
      if (uVar25 == 0x75) {
        uVar25 = (ulonglong)(uint)local_2b8.i._4_4_;
        uVar36 = 0;
        local_3ac = "-+   0X0x";
        uVar15 = ZEXT48(local_2b8.p);
        goto LAB_00025728;
      }
      if (uVar25 != 0x78) goto LAB_000244ec;
      goto LAB_00024450;
    }
    uVar37 = ZEXT48(local_2b8.p);
    if (uVar37 == 0) {
      uVar37 = ZEXT48(&DAT_000101ea);
    }
LAB_00024758:
    if (0x7ffffffe < (uVar19 & 0xffffffff)) {
      uVar19 = 0x7fffffff;
    }
    uVar12 = strnlen((c_char *)uVar37,(usize)uVar19);
    uVar19 = (ulonglong)uVar12;
    local_3ac = "-+   0X0x";
    uVar24 = uVar37 + uVar19;
    uVar36 = 0;
    if ((iVar29 < 0) && (*(char *)uVar24 != '\0')) goto LAB_000259a8;
  }
  sVar13 = (size_t)(uVar24 - uVar37);
  if ((int)uVar19 <= (int)sVar13) {
    uVar19 = uVar24 - uVar37;
  }
  if ((int)uVar19 <= (int)(0x7fffffff - (size_t)uVar36)) {
    l = (int)(uVar36 + uVar19);
    if (w <= l) {
      uVar38 = uVar36 + uVar19;
    }
    iVar29 = 0x4b;
    if ((ulonglong)(0x7fffffffU - iVar17) < (uVar38 & 0xffffffff)) goto LAB_000259ac;
    iVar17 = (int)uVar38;
    pad(f,' ',iVar17,l,uVar16);
    if ((f->flags & 0x20) == 0) {
      __fwritex(local_3ac,(size_t)uVar36,(FILE *)f);
    }
    pad(f,'0',iVar17,l,uVar16 ^ 0x10000);
    pad(f,'0',(int)uVar19,sVar13,0);
    if ((f->flags & 0x20) == 0) {
      __fwritex((uchar *)uVar37,sVar13,(FILE *)f);
    }
    pad(f,' ',iVar17,l,uVar16 ^ 0x2000);
    uVar36 = uVar38;
LAB_000258f4:
    goto LAB_00023e40;
  }
LAB_000259a8:
  iVar29 = 0x4b;
  goto LAB_000259ac;
LAB_0002599c:
  *(uint *)((int)nl_type + (int)((uVar36 & 0xffffffff) << 2)) = (uint)bVar42;
  goto LAB_00023e3c;
}

