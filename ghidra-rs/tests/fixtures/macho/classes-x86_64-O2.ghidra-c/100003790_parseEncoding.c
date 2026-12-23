
/* (anonymous namespace)::itanium_demangle::AbstractManglingParser<(anonymous
   namespace)::itanium_demangle::ManglingParser<(anonymous namespace)::DefaultAllocator>, (anonymous
   namespace)::DefaultAllocator>::parseEncoding(bool) */

Node * (anonymous_namespace)::itanium_demangle::
       AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,(anonymous_namespace)::DefaultAllocator>
       ::parseEncoding(bool param_1)

{
  byte bVar1;
  AbstractManglingParser AVar2;
  long lVar3;
  long lVar4;
  ulong uVar5;
  AbstractManglingParser *pAVar6;
  undefined1 auVar7 [16];
  undefined1 auVar8 [16];
  undefined1 auVar9 [16];
  undefined1 auVar10 [16];
  Node *pNVar11;
  char cVar12;
  uint uVar13;
  char *pcVar14;
  char *pcVar15;
  Node *pNVar16;
  byte *pbVar17;
  long lVar18;
  long *plVar19;
  void *pvVar20;
  byte *pbVar21;
  long lVar22;
  ulong uVar23;
  long extraout_RDX;
  undefined7 in_register_00000039;
  AbstractManglingParser *this;
  ulong uVar24;
  long *plVar25;
  size_t sVar26;
  bool bVar27;
  undefined1 auVar28 [16];
  SaveTemplateParams local_138 [152];
  Node *local_a0;
  ulong local_98;
  AbstractManglingParser *local_90;
  Node *local_88;
  Node *local_80;
  Node *local_78;
  ulong local_70;
  undefined1 local_68 [16];
  undefined8 local_58;
  FunctionRefQual local_50 [8];
  ulong local_48;
  char local_40;
  char local_31;
  
  this = (AbstractManglingParser *)CONCAT71(in_register_00000039,param_1);
  SaveTemplateParams::SaveTemplateParams(local_138,this);
  auVar7._8_8_ = local_68._8_8_;
  auVar7._0_8_ = local_68._0_8_;
  auVar28._8_8_ = local_68._8_8_;
  auVar28._0_8_ = local_68._0_8_;
  pcVar15 = *(char **)this;
  pcVar14 = *(char **)(this + 8);
  if (pcVar14 == pcVar15) {
LAB_10000382d:
    local_58 = (Node *)(((ulong)local_58 >> 0x10 & 0xffff) << 0x10);
    local_50[0] = (FunctionRefQual)0x0;
    local_48 = *(long *)(this + 0x2d8) - *(long *)(this + 0x2d0) >> 3;
    local_40 = '\0';
    local_a0 = (Node *)parseName((AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,(anonymous_namespace)::DefaultAllocator>
                                  *)this,(NameState *)&local_58);
    auVar28._8_8_ = local_68._8_8_;
    auVar28._0_8_ = local_68._0_8_;
    if (local_a0 == (Node *)0x0) goto LAB_10000404b;
    lVar18 = *(long *)(this + 0x2d0);
    uVar23 = *(long *)(this + 0x2d8) - lVar18 >> 3;
    if (local_48 < uVar23) {
      if ((*(long **)(this + 0x298) == *(long **)(this + 0x2a0)) ||
         (plVar25 = (long *)**(long **)(this + 0x298), plVar25 == (long *)0x0)) goto LAB_10000404b;
      lVar22 = *plVar25;
      lVar3 = plVar25[1];
      uVar24 = local_48;
      do {
        lVar4 = *(long *)(lVar18 + uVar24 * 8);
        uVar5 = *(ulong *)(lVar4 + 0x10);
        if ((ulong)(lVar3 - lVar22 >> 3) <= uVar5) goto LAB_10000404b;
        *(undefined8 *)(lVar4 + 0x18) = *(undefined8 *)(lVar22 + uVar5 * 8);
        uVar24 = uVar24 + 1;
      } while (uVar23 != uVar24);
    }
    *(ulong *)(this + 0x2d8) = lVar18 + local_48 * 8;
    pbVar21 = *(byte **)this;
    pbVar17 = *(byte **)(this + 8);
    pNVar16 = local_a0;
    if ((pbVar17 == pbVar21) ||
       ((local_68 = auVar28, *pbVar21 - 0x2e < 0x32 &&
        ((0x2000000800001U >> ((ulong)(*pbVar21 - 0x2e) & 0x3f) & 1) != 0)))) goto LAB_10000404e;
    local_88 = (Node *)0x0;
    if ((0xc < (ulong)((long)pbVar17 - (long)pbVar21)) &&
       (*(long *)(pbVar21 + 5) == 0x4966695f656c6261 && *(long *)pbVar21 == 0x6c62616e65396155)) {
      pbVar21 = pbVar21 + 0xd;
      *(byte **)this = pbVar21;
      local_70 = *(long *)(this + 0x18) - *(long *)(this + 0x10) >> 3;
      pNVar16 = (Node *)0x0;
      while( true ) {
        if ((pbVar21 != pbVar17) && (*pbVar21 == 0x45)) {
          *(byte **)this = pbVar21 + 1;
          local_68 = popTrailingNodeArray
                               ((AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,(anonymous_namespace)::DefaultAllocator>
                                 *)this,local_70);
          local_88 = make<(anonymous_namespace)::itanium_demangle::EnableIfAttr,(anonymous_namespace)::itanium_demangle::NodeArray>
                               ((AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,(anonymous_namespace)::DefaultAllocator>
                                 *)this,(NodeArray *)local_68);
          goto LAB_100003960;
        }
        lVar18 = parseTemplateArg((AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,(anonymous_namespace)::DefaultAllocator>
                                   *)this);
        if (lVar18 == 0) break;
        plVar25 = *(long **)(this + 0x18);
        if (plVar25 == *(long **)(this + 0x20)) {
          pAVar6 = *(AbstractManglingParser **)(this + 0x10);
          sVar26 = (long)plVar25 - (long)pAVar6;
          if (pAVar6 == this + 0x28) {
            pvVar20 = _malloc(sVar26 * 2);
            if (pvVar20 == (void *)0x0) goto LAB_10000415f;
            _memmove(pvVar20,pAVar6,sVar26);
            *(void **)(this + 0x10) = pvVar20;
          }
          else {
            pvVar20 = _realloc(pAVar6,sVar26 * 2);
            *(void **)(this + 0x10) = pvVar20;
            if (pvVar20 == (void *)0x0) goto LAB_10000415f;
          }
          plVar25 = (long *)((long)pvVar20 + sVar26);
          *(void **)(this + 0x20) = (void *)((long)pvVar20 + ((long)sVar26 >> 2) * 8);
        }
        *(long **)(this + 0x18) = plVar25 + 1;
        *plVar25 = lVar18;
        pbVar21 = *(byte **)this;
        pbVar17 = *(byte **)(this + 8);
      }
      goto LAB_10000404e;
    }
LAB_100003960:
    local_80 = (Node *)0x0;
    if ((local_58._0_1_ == (NameState)0x0) && (local_58._1_1_ != '\0')) {
      local_80 = (Node *)parseType((AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,(anonymous_namespace)::DefaultAllocator>
                                    *)this);
      auVar28 = local_68;
      if (local_80 == (Node *)0x0) goto LAB_10000404b;
    }
    local_68._0_8_ = (Node *)0x0;
    local_68._8_8_ = 0;
    auVar28 = ZEXT816(0);
    pcVar14 = *(char **)this;
    pcVar15 = *(char **)(this + 8);
    if ((pcVar14 == pcVar15) || (*pcVar14 != 'v')) {
      local_70 = *(long *)(this + 0x18) - *(long *)(this + 0x10);
      local_98 = (long)local_70 >> 3;
      local_31 = local_40;
      pNVar16 = (Node *)0x0;
      do {
        lVar18 = parseType((AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,(anonymous_namespace)::DefaultAllocator>
                            *)this);
        if (lVar18 == 0) goto LAB_10000404e;
        plVar25 = *(long **)(this + 0x18);
        if ((local_70 == (long)plVar25 - *(long *)(this + 0x10)) && (local_31 != '\0')) {
          plVar25 = *(long **)(this + 0x1330);
          lVar22 = plVar25[1];
          plVar19 = plVar25;
          if (lVar22 - 0xfd0U < 0xfffffffffffff010) {
            plVar19 = _malloc(0x1000);
            if (plVar19 == (long *)0x0) goto LAB_100004164;
            *plVar19 = (long)plVar25;
            plVar19[1] = 0;
            *(long **)(this + 0x1330) = plVar19;
            lVar22 = 0;
          }
          plVar19[1] = lVar22 + 0x20;
          *(undefined1 *)((long)plVar19 + lVar22 + 0x18) = 0x57;
          *(ushort *)((long)plVar19 + lVar22 + 0x19) =
               *(ushort *)((long)plVar19 + lVar22 + 0x19) & 0xf000 | 0x540;
          *(undefined ***)((long)plVar19 + lVar22 + 0x10) = &PTR_hasRHSComponentSlow_1000256c8;
          *(long *)((long)plVar19 + lVar22 + 0x20) = lVar18;
          lVar18 = (long)plVar19 + lVar22 + 0x10;
          plVar25 = *(long **)(this + 0x18);
        }
        if (plVar25 == *(long **)(this + 0x20)) {
          pAVar6 = *(AbstractManglingParser **)(this + 0x10);
          sVar26 = (long)plVar25 - (long)pAVar6;
          if (pAVar6 == this + 0x28) {
            local_90 = pAVar6;
            pvVar20 = _malloc(sVar26 * 2);
            if (pvVar20 == (void *)0x0) {
LAB_10000415f:
                    /* WARNING: Subroutine does not return */
              _abort();
            }
            _memmove(pvVar20,local_90,sVar26);
            *(void **)(this + 0x10) = pvVar20;
          }
          else {
            pvVar20 = _realloc(pAVar6,sVar26 * 2);
            *(void **)(this + 0x10) = pvVar20;
            if (pvVar20 == (void *)0x0) goto LAB_10000415f;
          }
          plVar25 = (long *)((long)pvVar20 + sVar26);
          *(void **)(this + 0x20) = (void *)((long)pvVar20 + ((long)sVar26 >> 2) * 8);
        }
        *(long **)(this + 0x18) = plVar25 + 1;
        *plVar25 = lVar18;
      } while ((*(byte **)(this + 8) != *(byte **)this) &&
              ((uVar13 = **(byte **)this - 0x2e, 0x31 < uVar13 ||
               ((0x2000800800001U >> ((ulong)uVar13 & 0x3f) & 1) == 0))));
      auVar28 = popTrailingNodeArray
                          ((AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,(anonymous_namespace)::DefaultAllocator>
                            *)this,local_98);
      pcVar14 = *(char **)this;
      pcVar15 = *(char **)(this + 8);
    }
    else {
      pcVar14 = pcVar14 + 1;
      *(char **)this = pcVar14;
    }
    local_78 = (Node *)0x0;
    local_68 = auVar28;
    if ((pcVar14 != pcVar15) && (*pcVar14 == 'Q')) {
      *(char **)this = pcVar14 + 1;
      AVar2 = this[0x30a];
      this[0x30a] = (AbstractManglingParser)0x1;
      local_78 = (Node *)parseExpr((AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,(anonymous_namespace)::DefaultAllocator>
                                    *)this);
      this[0x30a] = AVar2;
      auVar28 = local_68;
      if (local_78 == (Node *)0x0) goto LAB_10000404b;
    }
    pNVar16 = make<(anonymous_namespace)::itanium_demangle::FunctionEncoding,(anonymous_namespace)::itanium_demangle::Node*&,(anonymous_namespace)::itanium_demangle::Node*&,(anonymous_namespace)::itanium_demangle::NodeArray&,(anonymous_namespace)::itanium_demangle::Node*&,(anonymous_namespace)::itanium_demangle::Node*&,(anonymous_namespace)::itanium_demangle::Qualifiers&,(anonymous_namespace)::itanium_demangle::FunctionRefQual&>
                        ((AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,(anonymous_namespace)::DefaultAllocator>
                          *)this,&local_80,&local_a0,(NodeArray *)local_68,&local_88,&local_78,
                         (Qualifiers *)((long)&local_58 + 4),local_50);
LAB_100004008:
  }
  else {
    if (*pcVar15 == 'G') {
      if (1 < (ulong)((long)pcVar14 - (long)pcVar15)) {
        cVar12 = pcVar15[1];
        if (cVar12 == 'I') {
          *(char **)this = pcVar15 + 2;
          local_58 = (Node *)0x0;
          cVar12 = parseModuleNameOpt((AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,(anonymous_namespace)::DefaultAllocator>
                                       *)this,(ModuleName **)&local_58);
          pNVar11 = local_58;
          auVar28._8_8_ = local_68._8_8_;
          auVar28._0_8_ = local_68._0_8_;
          if (local_58 != (Node *)0x0 && cVar12 == '\0') {
            plVar25 = *(long **)(this + 0x1330);
            lVar18 = plVar25[1];
            plVar19 = plVar25;
            if (lVar18 - 0xfc0U < 0xfffffffffffff010) {
              plVar19 = _malloc(0x1000);
              if (plVar19 == (long *)0x0) {
LAB_100004164:
                    /* WARNING: Subroutine does not return */
                std::terminate();
              }
              *plVar19 = (long)plVar25;
              plVar19[1] = 0;
              *(long **)(this + 0x1330) = plVar19;
              lVar18 = 0;
            }
            plVar19[1] = lVar18 + 0x30;
            pNVar16 = (Node *)((long)plVar19 + lVar18 + 0x10);
            *(undefined1 *)((long)plVar19 + lVar18 + 0x18) = 0x15;
            *(ushort *)((long)plVar19 + lVar18 + 0x19) =
                 *(ushort *)((long)plVar19 + lVar18 + 0x19) & 0xf000 | 0x540;
            *(undefined ***)((long)plVar19 + lVar18 + 0x10) = &PTR_hasRHSComponentSlow_1000232e0;
            *(char **)((long)plVar19 + lVar18 + 0x20) = "initializer for module ";
            *(undefined8 *)((long)plVar19 + lVar18 + 0x28) = 0x17;
            *(Node **)((long)plVar19 + lVar18 + 0x30) = pNVar11;
            goto LAB_10000404e;
          }
        }
        else if (cVar12 == 'R') {
          *(char **)this = pcVar15 + 2;
          local_58 = (Node *)parseName((AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,(anonymous_namespace)::DefaultAllocator>
                                        *)this,(NameState *)0x0);
          auVar8._8_8_ = local_68._8_8_;
          auVar8._0_8_ = local_68._0_8_;
          auVar28._8_8_ = local_68._8_8_;
          auVar28._0_8_ = local_68._0_8_;
          if (local_58 != (Node *)0x0) {
            pbVar17 = *(byte **)this;
            pbVar21 = *(byte **)(this + 8);
            bVar27 = true;
            if (((pbVar21 != pbVar17) && (bVar1 = *pbVar17, '/' < (char)bVar1)) &&
               ((byte)(bVar1 + 0xbf) < 0x1a || bVar1 < 0x3a)) {
              do {
                bVar1 = *pbVar17;
                if (((char)bVar1 < '0') || (0x19 < (byte)(bVar1 + 0xbf) && 0x39 < bVar1)) break;
                pbVar17 = pbVar17 + 1;
                *(byte **)this = pbVar17;
              } while (pbVar17 != pbVar21);
              bVar27 = false;
            }
            if ((pbVar17 == pbVar21) || (*pbVar17 != 0x5f)) {
              auVar28 = auVar8;
              if (!bVar27) goto LAB_10000404b;
            }
            else {
              *(byte **)this = pbVar17 + 1;
            }
            pNVar16 = make<(anonymous_namespace)::itanium_demangle::SpecialName,char_const(&)[25],(anonymous_namespace)::itanium_demangle::Node*&>
                                ((char *)this,(Node **)&local_58);
            goto LAB_100004008;
          }
        }
        else {
          auVar28 = auVar7;
          if (cVar12 == 'V') {
            *(char **)this = pcVar15 + 2;
            lVar18 = parseName((AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,(anonymous_namespace)::DefaultAllocator>
                                *)this,(NameState *)0x0);
            auVar28._8_8_ = local_68._8_8_;
            auVar28._0_8_ = local_68._0_8_;
            if (lVar18 != 0) {
              plVar25 = *(long **)(this + 0x1330);
              lVar22 = plVar25[1];
              plVar19 = plVar25;
              if (lVar22 - 0xfc0U < 0xfffffffffffff010) {
                plVar19 = _malloc(0x1000);
                if (plVar19 == (long *)0x0) goto LAB_100004164;
                *plVar19 = (long)plVar25;
                plVar19[1] = 0;
                *(long **)(this + 0x1330) = plVar19;
                lVar22 = 0;
              }
              plVar19[1] = lVar22 + 0x30;
              pNVar16 = (Node *)((long)plVar19 + lVar22 + 0x10);
              *(undefined1 *)((long)plVar19 + lVar22 + 0x18) = 0x15;
              *(ushort *)((long)plVar19 + lVar22 + 0x19) =
                   *(ushort *)((long)plVar19 + lVar22 + 0x19) & 0xf000 | 0x540;
              *(undefined ***)((long)plVar19 + lVar22 + 0x10) = &PTR_hasRHSComponentSlow_1000232e0;
              *(char **)((long)plVar19 + lVar22 + 0x20) = "guard variable for ";
              *(undefined8 *)((long)plVar19 + lVar22 + 0x28) = 0x13;
              *(long *)((long)plVar19 + lVar22 + 0x30) = lVar18;
              goto LAB_10000404e;
            }
          }
        }
      }
      goto LAB_10000404b;
    }
    if (*pcVar15 != 'T') goto LAB_10000382d;
    if ((ulong)((long)pcVar14 - (long)pcVar15) < 2) {
switchD_1000037fe_caseD_42:
      pcVar15 = pcVar15 + 1;
      *(char **)this = pcVar15;
      if (pcVar14 == pcVar15) {
        bVar27 = false;
      }
      else {
        bVar27 = *pcVar15 == 'v';
      }
      cVar12 = parseCallOffset((AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,(anonymous_namespace)::DefaultAllocator>
                                *)this);
      auVar28._8_8_ = local_68._8_8_;
      auVar28._0_8_ = local_68._0_8_;
      if (cVar12 == '\0') {
        local_58 = (Node *)parseEncoding(param_1);
        auVar28._8_8_ = local_68._8_8_;
        auVar28._0_8_ = local_68._0_8_;
        if (local_58 != (Node *)0x0) {
          if (bVar27) {
            pNVar16 = make<(anonymous_namespace)::itanium_demangle::SpecialName,char_const(&)[18],(anonymous_namespace)::itanium_demangle::Node*&>
                                ((char *)this,(Node **)&local_58);
          }
          else {
            pNVar16 = make<(anonymous_namespace)::itanium_demangle::SpecialName,char_const(&)[22],(anonymous_namespace)::itanium_demangle::Node*&>
                                ((char *)this,(Node **)&local_58);
          }
          goto LAB_100004008;
        }
      }
    }
    else {
      switch(pcVar15[1]) {
      case 'A':
        *(char **)this = pcVar15 + 2;
        local_58 = (Node *)parseTemplateArg((AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,(anonymous_namespace)::DefaultAllocator>
                                             *)this);
        auVar28._8_8_ = local_68._8_8_;
        auVar28._0_8_ = local_68._0_8_;
        if (local_58 != (Node *)0x0) {
          pNVar16 = make<(anonymous_namespace)::itanium_demangle::SpecialName,char_const(&)[31],(anonymous_namespace)::itanium_demangle::Node*&>
                              ((char *)this,(Node **)&local_58);
          goto LAB_100004008;
        }
        break;
      default:
        goto switchD_1000037fe_caseD_42;
      case 'C':
        *(char **)this = pcVar15 + 2;
        local_58 = (Node *)parseType((AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,(anonymous_namespace)::DefaultAllocator>
                                      *)this);
        auVar28._8_8_ = local_68._8_8_;
        auVar28._0_8_ = local_68._0_8_;
        if (local_58 != (Node *)0x0) {
          parseNumber((AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,(anonymous_namespace)::DefaultAllocator>
                       *)this,true);
          auVar10._8_8_ = local_68._8_8_;
          auVar10._0_8_ = local_68._0_8_;
          auVar9._8_8_ = local_68._8_8_;
          auVar9._0_8_ = local_68._0_8_;
          auVar28._8_8_ = local_68._8_8_;
          auVar28._0_8_ = local_68._0_8_;
          if (((extraout_RDX != 0) &&
              (pcVar15 = *(char **)this, auVar28 = auVar9, pcVar15 != *(char **)(this + 8))) &&
             (auVar28 = auVar10, *pcVar15 == '_')) {
            *(char **)this = pcVar15 + 1;
            local_68._0_8_ =
                 parseType((AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,(anonymous_namespace)::DefaultAllocator>
                            *)this);
            auVar28._8_8_ = local_68._8_8_;
            auVar28._0_8_ = local_68._0_8_;
            if ((Node *)local_68._0_8_ != (Node *)0x0) {
              pNVar16 = make<(anonymous_namespace)::itanium_demangle::CtorVtableSpecialName,(anonymous_namespace)::itanium_demangle::Node*&,(anonymous_namespace)::itanium_demangle::Node*&>
                                  ((AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,(anonymous_namespace)::DefaultAllocator>
                                    *)this,(Node **)local_68,(Node **)&local_58);
              goto LAB_100004008;
            }
          }
        }
        break;
      case 'H':
        *(char **)this = pcVar15 + 2;
        local_58 = (Node *)parseName((AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,(anonymous_namespace)::DefaultAllocator>
                                      *)this,(NameState *)0x0);
        auVar28._8_8_ = local_68._8_8_;
        auVar28._0_8_ = local_68._0_8_;
        if (local_58 != (Node *)0x0) {
          pNVar16 = make<(anonymous_namespace)::itanium_demangle::SpecialName,char_const(&)[41],(anonymous_namespace)::itanium_demangle::Node*&>
                              ((char *)this,(Node **)&local_58);
          goto LAB_100004008;
        }
        break;
      case 'I':
        *(char **)this = pcVar15 + 2;
        local_58 = (Node *)parseType((AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,(anonymous_namespace)::DefaultAllocator>
                                      *)this);
        auVar28._8_8_ = local_68._8_8_;
        auVar28._0_8_ = local_68._0_8_;
        if (local_58 != (Node *)0x0) {
          pNVar16 = make<(anonymous_namespace)::itanium_demangle::SpecialName,char_const(&)[14],(anonymous_namespace)::itanium_demangle::Node*&>
                              ((char *)this,(Node **)&local_58);
          goto LAB_100004008;
        }
        break;
      case 'S':
        *(char **)this = pcVar15 + 2;
        local_58 = (Node *)parseType((AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,(anonymous_namespace)::DefaultAllocator>
                                      *)this);
        auVar28._8_8_ = local_68._8_8_;
        auVar28._0_8_ = local_68._0_8_;
        if (local_58 != (Node *)0x0) {
          pNVar16 = make<(anonymous_namespace)::itanium_demangle::SpecialName,char_const(&)[19],(anonymous_namespace)::itanium_demangle::Node*&>
                              ((char *)this,(Node **)&local_58);
          goto LAB_100004008;
        }
        break;
      case 'T':
        *(char **)this = pcVar15 + 2;
        local_58 = (Node *)parseType((AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,(anonymous_namespace)::DefaultAllocator>
                                      *)this);
        auVar28._8_8_ = local_68._8_8_;
        auVar28._0_8_ = local_68._0_8_;
        if (local_58 != (Node *)0x0) {
          pNVar16 = make<(anonymous_namespace)::itanium_demangle::SpecialName,char_const(&)[9],(anonymous_namespace)::itanium_demangle::Node*&>
                              ((char *)this,(Node **)&local_58);
          goto LAB_100004008;
        }
        break;
      case 'V':
        *(char **)this = pcVar15 + 2;
        local_58 = (Node *)parseType((AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,(anonymous_namespace)::DefaultAllocator>
                                      *)this);
        auVar28._8_8_ = local_68._8_8_;
        auVar28._0_8_ = local_68._0_8_;
        if (local_58 != (Node *)0x0) {
          pNVar16 = make<(anonymous_namespace)::itanium_demangle::SpecialName,char_const(&)[12],(anonymous_namespace)::itanium_demangle::Node*&>
                              ((char *)this,(Node **)&local_58);
          goto LAB_100004008;
        }
        break;
      case 'W':
        *(char **)this = pcVar15 + 2;
        local_58 = (Node *)parseName((AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,(anonymous_namespace)::DefaultAllocator>
                                      *)this,(NameState *)0x0);
        auVar28._8_8_ = local_68._8_8_;
        auVar28._0_8_ = local_68._0_8_;
        if (local_58 != (Node *)0x0) {
          pNVar16 = make<(anonymous_namespace)::itanium_demangle::SpecialName,char_const(&)[34],(anonymous_namespace)::itanium_demangle::Node*&>
                              ((AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,(anonymous_namespace)::DefaultAllocator>
                                *)this,"thread-local wrapper routine for ",(Node **)&local_58);
          goto LAB_100004008;
        }
        break;
      case 'c':
        *(char **)this = pcVar15 + 2;
        cVar12 = parseCallOffset((AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,(anonymous_namespace)::DefaultAllocator>
                                  *)this);
        auVar28._8_8_ = local_68._8_8_;
        auVar28._0_8_ = local_68._0_8_;
        if (cVar12 == '\0') {
          cVar12 = parseCallOffset((AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,(anonymous_namespace)::DefaultAllocator>
                                    *)this);
          auVar28._8_8_ = local_68._8_8_;
          auVar28._0_8_ = local_68._0_8_;
          if (cVar12 == '\0') {
            local_58 = (Node *)parseEncoding(param_1);
            auVar28._8_8_ = local_68._8_8_;
            auVar28._0_8_ = local_68._0_8_;
            if (local_58 != (Node *)0x0) {
              pNVar16 = make<(anonymous_namespace)::itanium_demangle::SpecialName,char_const(&)[27],(anonymous_namespace)::itanium_demangle::Node*&>
                                  ((char *)this,(Node **)&local_58);
              goto LAB_100004008;
            }
          }
        }
      }
    }
LAB_10000404b:
    pNVar16 = (Node *)0x0;
    local_68 = auVar28;
  }
LAB_10000404e:
  SaveTemplateParams::~SaveTemplateParams(local_138);
  return pNVar16;
}

