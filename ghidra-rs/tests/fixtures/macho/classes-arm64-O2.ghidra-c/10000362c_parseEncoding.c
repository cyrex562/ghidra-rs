
/* (anonymous namespace)::itanium_demangle::AbstractManglingParser<(anonymous
   namespace)::itanium_demangle::ManglingParser<(anonymous namespace)::DefaultAllocator>, (anonymous
   namespace)::DefaultAllocator>::parseEncoding(bool) */

Node * (anonymous_namespace)::itanium_demangle::
       AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,(anonymous_namespace)::DefaultAllocator>
       ::parseEncoding(bool param_1)

{
  char *pcVar1;
  long lVar2;
  byte bVar3;
  char cVar4;
  AbstractManglingParser AVar5;
  uint uVar6;
  undefined1 auVar7 [16];
  undefined1 auVar8 [16];
  undefined1 auVar9 [16];
  undefined1 auVar10 [16];
  undefined1 auVar11 [16];
  undefined1 auVar12 [16];
  Node *pNVar13;
  bool bVar14;
  AbstractManglingParser *this;
  ulong uVar15;
  Node *pNVar16;
  long lVar17;
  undefined8 *puVar18;
  undefined8 *puVar19;
  long extraout_x1;
  byte *pbVar20;
  long lVar21;
  char *pcVar22;
  byte *pbVar23;
  long lVar24;
  char *pcVar25;
  undefined8 *puVar26;
  long *plVar27;
  void *pvVar28;
  size_t sVar29;
  AbstractManglingParser *pAVar30;
  undefined1 auVar31 [16];
  Node *local_150;
  Node *local_148;
  undefined1 local_140 [16];
  Node *local_130;
  Node *local_128;
  Node *local_120;
  FunctionRefQual local_118 [8];
  ulong local_110;
  char local_108;
  SaveTemplateParams aSStack_100 [160];
  
  this = (AbstractManglingParser *)(ulong)param_1;
  SaveTemplateParams::SaveTemplateParams(aSStack_100,this);
  auVar11._8_8_ = local_140._8_8_;
  auVar11._0_8_ = local_140._0_8_;
  auVar31._8_8_ = local_140._8_8_;
  auVar31._0_8_ = local_140._0_8_;
  pcVar1 = *(char **)this;
  pcVar22 = *(char **)(this + 8);
  if (pcVar22 == pcVar1) {
LAB_1000036f0:
    local_120 = (Node *)(((ulong)local_120 >> 0x10 & 0xffff) << 0x10);
    local_118[0] = (FunctionRefQual)0x0;
    local_110 = *(long *)(this + 0x2d8) - *(long *)(this + 0x2d0) >> 3;
    local_108 = '\0';
    pNVar16 = (Node *)parseName((AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,(anonymous_namespace)::DefaultAllocator>
                                 *)this,(NameState *)&local_120);
    auVar31._8_8_ = local_140._8_8_;
    auVar31._0_8_ = local_140._0_8_;
    auVar7._8_8_ = local_140._8_8_;
    auVar7._0_8_ = local_140._0_8_;
    local_128 = pNVar16;
    if (pNVar16 == (Node *)0x0) goto LAB_100003f40;
    lVar24 = *(long *)(this + 0x2d0);
    uVar15 = *(long *)(this + 0x2d8) - lVar24 >> 3;
    lVar17 = uVar15 - local_110;
    if (local_110 <= uVar15 && lVar17 != 0) {
      if ((*(undefined8 **)(this + 0x298) == *(undefined8 **)(this + 0x2a0)) ||
         (plVar27 = (long *)**(undefined8 **)(this + 0x298), plVar27 == (long *)0x0))
      goto LAB_100003f3c;
      lVar21 = *plVar27;
      lVar2 = plVar27[1];
      plVar27 = (long *)(lVar24 + local_110 * 8);
      do {
        uVar15 = *(ulong *)(*plVar27 + 0x10);
        if ((ulong)(lVar2 - lVar21 >> 3) <= uVar15) goto LAB_100003f3c;
        *(undefined8 *)(*plVar27 + 0x18) = *(undefined8 *)(lVar21 + uVar15 * 8);
        lVar17 = lVar17 + -1;
        plVar27 = plVar27 + 1;
      } while (lVar17 != 0);
    }
    *(ulong *)(this + 0x2d8) = lVar24 + local_110 * 8;
    pbVar20 = *(byte **)this;
    pbVar23 = *(byte **)(this + 8);
    local_140 = auVar7;
    if ((pbVar23 == pbVar20) ||
       (local_140 = auVar31,
       *pbVar20 - 0x2e < 0x32 && (1L << ((ulong)(*pbVar20 - 0x2e) & 0x3f) & 0x2000000800001U) != 0))
    goto LAB_100003f40;
    local_130 = (Node *)0x0;
    if ((0xc < (ulong)((long)pbVar23 - (long)pbVar20)) &&
       (*(long *)pbVar20 == 0x6c62616e65396155 && *(long *)(pbVar20 + 5) == 0x4966695f656c6261)) {
      pbVar20 = pbVar20 + 0xd;
      *(byte **)this = pbVar20;
      lVar17 = *(long *)(this + 0x10);
      lVar24 = *(long *)(this + 0x18);
      while( true ) {
        if ((pbVar20 != pbVar23) && (*pbVar20 == 0x45)) {
          *(byte **)this = pbVar20 + 1;
          local_140 = popTrailingNodeArray
                                ((AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,(anonymous_namespace)::DefaultAllocator>
                                  *)this,lVar24 - lVar17 >> 3);
          local_130 = make<(anonymous_namespace)::itanium_demangle::EnableIfAttr,(anonymous_namespace)::itanium_demangle::NodeArray>
                                ((AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,(anonymous_namespace)::DefaultAllocator>
                                  *)this,(NodeArray *)local_140);
          goto LAB_100003814;
        }
        lVar21 = parseTemplateArg((AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,(anonymous_namespace)::DefaultAllocator>
                                   *)this);
        auVar31._8_8_ = local_140._8_8_;
        auVar31._0_8_ = local_140._0_8_;
        if (lVar21 == 0) break;
        plVar27 = *(long **)(this + 0x18);
        if (plVar27 == *(long **)(this + 0x20)) {
          pAVar30 = *(AbstractManglingParser **)(this + 0x10);
          sVar29 = (long)plVar27 - (long)pAVar30;
          if (pAVar30 == this + 0x28) {
            pvVar28 = _malloc(sVar29 * 2);
            if (pvVar28 == (void *)0x0) goto LAB_100003f98;
            _memmove(pvVar28,pAVar30,sVar29);
            *(void **)(this + 0x10) = pvVar28;
          }
          else {
            pvVar28 = _realloc(pAVar30,sVar29 * 2);
            *(void **)(this + 0x10) = pvVar28;
            if (pvVar28 == (void *)0x0) goto LAB_100003f98;
          }
          plVar27 = (long *)((long)pvVar28 + sVar29);
          *(void **)(this + 0x20) = (void *)((long)pvVar28 + ((long)sVar29 >> 2) * 8);
        }
        *plVar27 = lVar21;
        *(long **)(this + 0x18) = plVar27 + 1;
        pbVar20 = *(byte **)this;
        pbVar23 = *(byte **)(this + 8);
      }
      goto LAB_100003f3c;
    }
LAB_100003814:
    local_148 = (Node *)0x0;
    if ((((ulong)local_120 & 1) == 0) && (((ulong)local_120 & 0x100) != 0)) {
      local_148 = (Node *)parseType((AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,(anonymous_namespace)::DefaultAllocator>
                                     *)this);
      auVar31 = local_140;
      if (local_148 == (Node *)0x0) goto LAB_100003f3c;
    }
    cVar4 = local_108;
    local_140._0_8_ = (Node *)0x0;
    local_140._8_8_ = 0;
    auVar31 = ZEXT816(0);
    pcVar1 = *(char **)this;
    pcVar22 = *(char **)(this + 8);
    if ((pcVar1 == pcVar22) || (pcVar25 = pcVar1 + 1, *pcVar1 != 'v')) {
      lVar17 = *(long *)(this + 0x10);
      lVar24 = *(long *)(this + 0x18);
      do {
        puVar18 = (undefined8 *)
                  parseType((AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,(anonymous_namespace)::DefaultAllocator>
                             *)this);
        auVar31._8_8_ = local_140._8_8_;
        auVar31._0_8_ = local_140._0_8_;
        if (puVar18 == (undefined8 *)0x0) goto LAB_100003f3c;
        puVar19 = *(undefined8 **)(this + 0x18);
        puVar26 = puVar18;
        if (lVar24 - lVar17 == (long)puVar19 - *(long *)(this + 0x10) && cVar4 != '\0') {
          pvVar28 = *(void **)(this + 0x1328);
          lVar21 = *(long *)((long)pvVar28 + 8);
          puVar19 = pvVar28;
          if (lVar21 - 0xfd0U < 0xfffffffffffff00f || lVar21 == -0x21) {
            puVar19 = _malloc(0x1000);
            if (puVar19 == (void *)0x0) goto LAB_100003f9c;
            lVar21 = 0;
            *puVar19 = pvVar28;
            puVar19[1] = 0;
            *(undefined8 **)(this + 0x1328) = puVar19;
          }
          *(long *)((long)puVar19 + 8) = lVar21 + 0x20;
          puVar26 = (undefined8 *)((long)puVar19 + lVar21 + 0x10);
          *puVar26 = &PTR_hasRHSComponentSlow_10002e6b8;
          *(undefined1 *)((long)puVar19 + lVar21 + 0x18) = 0x57;
          *(ushort *)((long)puVar19 + lVar21 + 0x19) =
               *(ushort *)((long)puVar19 + lVar21 + 0x19) & 0xf000 | 0x540;
          *(undefined8 **)((long)puVar19 + lVar21 + 0x20) = puVar18;
          puVar19 = *(undefined8 **)(this + 0x18);
        }
        if (puVar19 == *(undefined8 **)(this + 0x20)) {
          pAVar30 = *(AbstractManglingParser **)(this + 0x10);
          sVar29 = (long)puVar19 - (long)pAVar30;
          if (pAVar30 == this + 0x28) {
            pvVar28 = _malloc(sVar29 * 2);
            if (pvVar28 == (void *)0x0) {
LAB_100003f98:
                    /* WARNING: Subroutine does not return */
              _abort();
            }
            _memmove(pvVar28,pAVar30,sVar29);
            *(void **)(this + 0x10) = pvVar28;
          }
          else {
            pvVar28 = _realloc(pAVar30,sVar29 * 2);
            *(void **)(this + 0x10) = pvVar28;
            if (pvVar28 == (void *)0x0) goto LAB_100003f98;
          }
          puVar19 = (undefined8 *)((long)pvVar28 + sVar29);
          *(void **)(this + 0x20) = (void *)((long)pvVar28 + ((long)sVar29 >> 2) * 8);
        }
        *puVar19 = puVar26;
        *(undefined8 **)(this + 0x18) = puVar19 + 1;
      } while ((*(byte **)(this + 8) != *(byte **)this) &&
              (uVar6 = **(byte **)this - 0x2e,
              0x31 < uVar6 || (1L << ((ulong)uVar6 & 0x3f) & 0x2000800800001U) == 0));
      auVar31 = popTrailingNodeArray
                          ((AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,(anonymous_namespace)::DefaultAllocator>
                            *)this,lVar24 - lVar17 >> 3);
      pcVar25 = *(char **)this;
      pcVar22 = *(char **)(this + 8);
    }
    else {
      *(char **)this = pcVar25;
    }
    local_150 = (Node *)0x0;
    local_140 = auVar31;
    if ((pcVar25 != pcVar22) && (*pcVar25 == 'Q')) {
      *(char **)this = pcVar25 + 1;
      AVar5 = this[0x30a];
      this[0x30a] = (AbstractManglingParser)0x1;
      local_150 = (Node *)parseExpr();
      this[0x30a] = AVar5;
      auVar31 = local_140;
      if (local_150 == (Node *)0x0) goto LAB_100003f3c;
    }
    pNVar16 = make<(anonymous_namespace)::itanium_demangle::FunctionEncoding,(anonymous_namespace)::itanium_demangle::Node*&,(anonymous_namespace)::itanium_demangle::Node*&,(anonymous_namespace)::itanium_demangle::NodeArray&,(anonymous_namespace)::itanium_demangle::Node*&,(anonymous_namespace)::itanium_demangle::Node*&,(anonymous_namespace)::itanium_demangle::Qualifiers&,(anonymous_namespace)::itanium_demangle::FunctionRefQual&>
                        ((AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,(anonymous_namespace)::DefaultAllocator>
                          *)this,&local_148,&local_128,(NodeArray *)local_140,&local_130,&local_150,
                         (Qualifiers *)((ulong)&local_120 | 4),local_118);
  }
  else {
    if (*pcVar1 == 'G') {
      if ((ulong)((long)pcVar22 - (long)pcVar1) < 2) goto LAB_100003f3c;
      cVar4 = pcVar1[1];
      if (cVar4 == 'I') {
        *(char **)this = pcVar1 + 2;
        local_120 = (Node *)0x0;
        uVar15 = parseModuleNameOpt((AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,(anonymous_namespace)::DefaultAllocator>
                                     *)this,(ModuleName **)&local_120);
        pNVar13 = local_120;
        auVar8._8_8_ = local_140._8_8_;
        auVar8._0_8_ = local_140._0_8_;
        pNVar16 = (Node *)0x0;
        if (((uVar15 & 1) == 0) && (local_140 = auVar8, local_120 != (Node *)0x0)) {
          pvVar28 = *(void **)(this + 0x1328);
          lVar17 = *(long *)((long)pvVar28 + 8);
          puVar18 = pvVar28;
          if (lVar17 - 0xfc0U < 0xfffffffffffff00f || lVar17 == -0x31) {
            puVar18 = _malloc(0x1000);
            if (puVar18 == (void *)0x0) {
LAB_100003f9c:
                    /* WARNING: Subroutine does not return */
              std::terminate();
            }
            lVar17 = 0;
            *puVar18 = pvVar28;
            puVar18[1] = 0;
            *(undefined8 **)(this + 0x1328) = puVar18;
          }
          *(long *)((long)puVar18 + 8) = lVar17 + 0x30;
          pNVar16 = (Node *)((long)puVar18 + lVar17 + 0x10);
          *(undefined ***)pNVar16 = &PTR_hasRHSComponentSlow_10002c2d8;
          *(undefined1 *)((long)puVar18 + lVar17 + 0x18) = 0x15;
          *(ushort *)((long)puVar18 + lVar17 + 0x19) =
               *(ushort *)((long)puVar18 + lVar17 + 0x19) & 0xf000 | 0x540;
          *(char **)((long)puVar18 + lVar17 + 0x20) = "initializer for module ";
          *(undefined8 *)((long)puVar18 + lVar17 + 0x28) = 0x17;
          *(Node **)((long)puVar18 + lVar17 + 0x30) = pNVar13;
        }
        goto LAB_100003f40;
      }
      if (cVar4 == 'R') {
        *(char **)this = pcVar1 + 2;
        local_120 = (Node *)parseName((AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,(anonymous_namespace)::DefaultAllocator>
                                       *)this,(NameState *)0x0);
        auVar12._8_8_ = local_140._8_8_;
        auVar12._0_8_ = local_140._0_8_;
        auVar31._8_8_ = local_140._8_8_;
        auVar31._0_8_ = local_140._0_8_;
        if (local_120 != (Node *)0x0) {
          pbVar20 = *(byte **)this;
          pbVar23 = *(byte **)(this + 8);
          if (((pbVar23 == pbVar20) || (bVar3 = *pbVar20, (char)bVar3 < '0')) ||
             ((0x39 < bVar3 && (0x19 < bVar3 - 0x41)))) {
            bVar14 = true;
            if (pbVar20 != pbVar23) goto LAB_1000039f4;
LAB_100003a44:
            auVar31 = auVar12;
            if (!bVar14) goto LAB_100003f3c;
          }
          else {
            do {
              bVar3 = *pbVar20;
              if (((char)bVar3 < '0') ||
                 (uVar6 = (uint)bVar3,
                 (uVar6 >= 0x3a && 0x18 < uVar6 - 0x41) && (uVar6 < 0x3a || uVar6 - 0x41 != 0x19)))
              break;
              pbVar20 = pbVar20 + 1;
              *(byte **)this = pbVar20;
            } while (pbVar20 != pbVar23);
            bVar14 = false;
            if (pbVar20 == pbVar23) goto LAB_100003a44;
LAB_1000039f4:
            if (*pbVar20 != 0x5f) goto LAB_100003a44;
            *(byte **)this = pbVar20 + 1;
          }
          pNVar16 = make<(anonymous_namespace)::itanium_demangle::SpecialName,char_const(&)[25],(anonymous_namespace)::itanium_demangle::Node*&>
                              ((char *)this,&local_120);
          goto LAB_100003e7c;
        }
      }
      else {
        auVar31 = auVar11;
        if (cVar4 == 'V') {
          *(char **)this = pcVar1 + 2;
          lVar17 = parseName((AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,(anonymous_namespace)::DefaultAllocator>
                              *)this,(NameState *)0x0);
          auVar31._8_8_ = local_140._8_8_;
          auVar31._0_8_ = local_140._0_8_;
          if (lVar17 != 0) {
            pvVar28 = *(void **)(this + 0x1328);
            lVar24 = *(long *)((long)pvVar28 + 8);
            puVar18 = pvVar28;
            if (lVar24 - 0xfc0U < 0xfffffffffffff00f || lVar24 == -0x31) {
              puVar18 = _malloc(0x1000);
              if (puVar18 == (void *)0x0) goto LAB_100003f9c;
              lVar24 = 0;
              *puVar18 = pvVar28;
              puVar18[1] = 0;
              *(undefined8 **)(this + 0x1328) = puVar18;
            }
            *(long *)((long)puVar18 + 8) = lVar24 + 0x30;
            pNVar16 = (Node *)((long)puVar18 + lVar24 + 0x10);
            *(undefined ***)pNVar16 = &PTR_hasRHSComponentSlow_10002c2d8;
            *(undefined1 *)((long)puVar18 + lVar24 + 0x18) = 0x15;
            *(ushort *)((long)puVar18 + lVar24 + 0x19) =
                 *(ushort *)((long)puVar18 + lVar24 + 0x19) & 0xf000 | 0x540;
            *(char **)((long)puVar18 + lVar24 + 0x20) = "guard variable for ";
            *(undefined8 *)((long)puVar18 + lVar24 + 0x28) = 0x13;
            *(long *)((long)puVar18 + lVar24 + 0x30) = lVar17;
            goto LAB_100003f40;
          }
        }
      }
LAB_100003f3c:
      pNVar16 = (Node *)0x0;
      local_140 = auVar31;
      goto LAB_100003f40;
    }
    if (*pcVar1 != 'T') goto LAB_1000036f0;
    if ((ulong)((long)pcVar22 - (long)pcVar1) < 2) {
LAB_100003b6c:
      pcVar1 = pcVar1 + 1;
      *(char **)this = pcVar1;
      if (pcVar22 == pcVar1) {
        bVar14 = false;
      }
      else {
        bVar14 = *pcVar1 == 'v';
      }
      uVar15 = parseCallOffset((AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,(anonymous_namespace)::DefaultAllocator>
                                *)this);
      auVar31._8_8_ = local_140._8_8_;
      auVar31._0_8_ = local_140._0_8_;
      if ((uVar15 & 1) == 0) {
        local_120 = (Node *)parseEncoding(param_1);
        auVar31._8_8_ = local_140._8_8_;
        auVar31._0_8_ = local_140._0_8_;
        if (local_120 != (Node *)0x0) {
          if (bVar14) {
            pNVar16 = make<(anonymous_namespace)::itanium_demangle::SpecialName,char_const(&)[18],(anonymous_namespace)::itanium_demangle::Node*&>
                                ((char *)this,&local_120);
          }
          else {
            pNVar16 = make<(anonymous_namespace)::itanium_demangle::SpecialName,char_const(&)[22],(anonymous_namespace)::itanium_demangle::Node*&>
                                ((char *)this,&local_120);
          }
          goto LAB_100003e7c;
        }
      }
      goto LAB_100003f3c;
    }
    bVar3 = pcVar1[1];
    if (bVar3 < 0x53) {
      if (bVar3 < 0x48) {
        if (bVar3 == 0x41) {
          *(char **)this = pcVar1 + 2;
          local_120 = (Node *)parseTemplateArg((AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,(anonymous_namespace)::DefaultAllocator>
                                                *)this);
          auVar31._8_8_ = local_140._8_8_;
          auVar31._0_8_ = local_140._0_8_;
          if (local_120 != (Node *)0x0) {
            pNVar16 = make<(anonymous_namespace)::itanium_demangle::SpecialName,char_const(&)[31],(anonymous_namespace)::itanium_demangle::Node*&>
                                ((char *)this,&local_120);
            goto LAB_100003e7c;
          }
        }
        else {
          if (bVar3 != 0x43) goto LAB_100003b6c;
          *(char **)this = pcVar1 + 2;
          local_120 = (Node *)parseType((AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,(anonymous_namespace)::DefaultAllocator>
                                         *)this);
          auVar31._8_8_ = local_140._8_8_;
          auVar31._0_8_ = local_140._0_8_;
          if (local_120 != (Node *)0x0) {
            parseNumber((AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,(anonymous_namespace)::DefaultAllocator>
                         *)this,true);
            auVar10._8_8_ = local_140._8_8_;
            auVar10._0_8_ = local_140._0_8_;
            auVar9._8_8_ = local_140._8_8_;
            auVar9._0_8_ = local_140._0_8_;
            auVar31._8_8_ = local_140._8_8_;
            auVar31._0_8_ = local_140._0_8_;
            if (((extraout_x1 != 0) &&
                (pcVar1 = *(char **)this, auVar31 = auVar9, pcVar1 != *(char **)(this + 8))) &&
               (auVar31 = auVar10, *pcVar1 == '_')) {
              *(char **)this = pcVar1 + 1;
              local_140._0_8_ =
                   parseType((AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,(anonymous_namespace)::DefaultAllocator>
                              *)this);
              auVar31._8_8_ = local_140._8_8_;
              auVar31._0_8_ = local_140._0_8_;
              if ((Node *)local_140._0_8_ != (Node *)0x0) {
                pNVar16 = make<(anonymous_namespace)::itanium_demangle::CtorVtableSpecialName,(anonymous_namespace)::itanium_demangle::Node*&,(anonymous_namespace)::itanium_demangle::Node*&>
                                    ((AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,(anonymous_namespace)::DefaultAllocator>
                                      *)this,(Node **)local_140,&local_120);
                goto LAB_100003e7c;
              }
            }
          }
        }
        goto LAB_100003f3c;
      }
      if (bVar3 == 0x48) {
        *(char **)this = pcVar1 + 2;
        local_120 = (Node *)parseName((AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,(anonymous_namespace)::DefaultAllocator>
                                       *)this,(NameState *)0x0);
        auVar31._8_8_ = local_140._8_8_;
        auVar31._0_8_ = local_140._0_8_;
        if (local_120 == (Node *)0x0) goto LAB_100003f3c;
        pNVar16 = make<(anonymous_namespace)::itanium_demangle::SpecialName,char_const(&)[41],(anonymous_namespace)::itanium_demangle::Node*&>
                            ((char *)this,&local_120);
      }
      else {
        if (bVar3 != 0x49) goto LAB_100003b6c;
        *(char **)this = pcVar1 + 2;
        local_120 = (Node *)parseType((AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,(anonymous_namespace)::DefaultAllocator>
                                       *)this);
        auVar31._8_8_ = local_140._8_8_;
        auVar31._0_8_ = local_140._0_8_;
        if (local_120 == (Node *)0x0) goto LAB_100003f3c;
        pNVar16 = make<(anonymous_namespace)::itanium_demangle::SpecialName,char_const(&)[14],(anonymous_namespace)::itanium_demangle::Node*&>
                            ((char *)this,&local_120);
      }
    }
    else {
      if (0x55 < bVar3) {
        if (bVar3 == 0x56) {
          *(char **)this = pcVar1 + 2;
          local_120 = (Node *)parseType((AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,(anonymous_namespace)::DefaultAllocator>
                                         *)this);
          auVar31._8_8_ = local_140._8_8_;
          auVar31._0_8_ = local_140._0_8_;
          if (local_120 != (Node *)0x0) {
            pNVar16 = make<(anonymous_namespace)::itanium_demangle::SpecialName,char_const(&)[12],(anonymous_namespace)::itanium_demangle::Node*&>
                                ((char *)this,&local_120);
            goto LAB_100003e7c;
          }
        }
        else if (bVar3 == 0x57) {
          *(char **)this = pcVar1 + 2;
          local_120 = (Node *)parseName((AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,(anonymous_namespace)::DefaultAllocator>
                                         *)this,(NameState *)0x0);
          auVar31._8_8_ = local_140._8_8_;
          auVar31._0_8_ = local_140._0_8_;
          if (local_120 != (Node *)0x0) {
            pNVar16 = make<(anonymous_namespace)::itanium_demangle::SpecialName,char_const(&)[34],(anonymous_namespace)::itanium_demangle::Node*&>
                                ((AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,(anonymous_namespace)::DefaultAllocator>
                                  *)this,"thread-local wrapper routine for ",&local_120);
            goto LAB_100003e7c;
          }
        }
        else {
          if (bVar3 != 99) goto LAB_100003b6c;
          *(char **)this = pcVar1 + 2;
          uVar15 = parseCallOffset((AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,(anonymous_namespace)::DefaultAllocator>
                                    *)this);
          auVar31._8_8_ = local_140._8_8_;
          auVar31._0_8_ = local_140._0_8_;
          if ((uVar15 & 1) == 0) {
            uVar15 = parseCallOffset((AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,(anonymous_namespace)::DefaultAllocator>
                                      *)this);
            auVar31._8_8_ = local_140._8_8_;
            auVar31._0_8_ = local_140._0_8_;
            if ((uVar15 & 1) == 0) {
              local_120 = (Node *)parseEncoding(param_1);
              auVar31._8_8_ = local_140._8_8_;
              auVar31._0_8_ = local_140._0_8_;
              if (local_120 != (Node *)0x0) {
                pNVar16 = make<(anonymous_namespace)::itanium_demangle::SpecialName,char_const(&)[27],(anonymous_namespace)::itanium_demangle::Node*&>
                                    ((char *)this,&local_120);
                goto LAB_100003e7c;
              }
            }
          }
        }
        goto LAB_100003f3c;
      }
      if (bVar3 == 0x53) {
        *(char **)this = pcVar1 + 2;
        local_120 = (Node *)parseType((AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,(anonymous_namespace)::DefaultAllocator>
                                       *)this);
        auVar31._8_8_ = local_140._8_8_;
        auVar31._0_8_ = local_140._0_8_;
        if (local_120 == (Node *)0x0) goto LAB_100003f3c;
        pNVar16 = make<(anonymous_namespace)::itanium_demangle::SpecialName,char_const(&)[19],(anonymous_namespace)::itanium_demangle::Node*&>
                            ((char *)this,&local_120);
      }
      else {
        if (bVar3 != 0x54) goto LAB_100003b6c;
        *(char **)this = pcVar1 + 2;
        local_120 = (Node *)parseType((AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,(anonymous_namespace)::DefaultAllocator>
                                       *)this);
        auVar31._8_8_ = local_140._8_8_;
        auVar31._0_8_ = local_140._0_8_;
        if (local_120 == (Node *)0x0) goto LAB_100003f3c;
        pNVar16 = make<(anonymous_namespace)::itanium_demangle::SpecialName,char_const(&)[9],(anonymous_namespace)::itanium_demangle::Node*&>
                            ((char *)this,&local_120);
      }
    }
  }
LAB_100003e7c:
LAB_100003f40:
  SaveTemplateParams::~SaveTemplateParams(aSStack_100);
  return pNVar16;
}

