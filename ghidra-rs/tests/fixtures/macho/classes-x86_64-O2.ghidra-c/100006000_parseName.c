
/* (anonymous namespace)::itanium_demangle::AbstractManglingParser<(anonymous
   namespace)::itanium_demangle::ManglingParser<(anonymous namespace)::DefaultAllocator>, (anonymous
   namespace)::DefaultAllocator>::parseName((anonymous
   namespace)::itanium_demangle::AbstractManglingParser<(anonymous
   namespace)::itanium_demangle::ManglingParser<(anonymous namespace)::DefaultAllocator>, (anonymous
   namespace)::DefaultAllocator>::NameState*) */

Node * __thiscall
(anonymous_namespace)::itanium_demangle::
AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,(anonymous_namespace)::DefaultAllocator>
::parseName(AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,(anonymous_namespace)::DefaultAllocator>
            *this,NameState *param_1)

{
  char *pcVar1;
  AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,(anonymous_namespace)::DefaultAllocator>
  *pAVar2;
  undefined8 uVar3;
  char *pcVar4;
  Node *pNVar5;
  void *pvVar6;
  ModuleName *pMVar7;
  long *plVar8;
  NameState NVar9;
  uint uVar10;
  long lVar11;
  char *pcVar12;
  long lVar13;
  size_t sVar14;
  long *plVar15;
  Node *local_d8 [19];
  Node *local_40;
  Node *local_38;
  
  pcVar1 = *(char **)this;
  pcVar4 = *(char **)(this + 8);
  if (pcVar4 == pcVar1) {
LAB_10000606e:
    local_d8[0] = (Node *)((ulong)local_d8[0] & 0xffffffffffffff00);
    pNVar5 = (Node *)parseUnscopedName(this,param_1,(bool *)local_d8);
    if (pNVar5 != (Node *)0x0) {
      if ((*(char **)(this + 8) == *(char **)this) || (**(char **)this != 'I')) {
        if (local_d8[0]._0_1_ != (SaveTemplateParams)0x0) {
          pNVar5 = (Node *)0x0;
        }
        return pNVar5;
      }
      if (local_d8[0]._0_1_ == (SaveTemplateParams)0x0) {
        plVar15 = *(long **)(this + 0x130);
        if (plVar15 == *(long **)(this + 0x138)) {
          pAVar2 = *(AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,(anonymous_namespace)::DefaultAllocator>
                     **)(this + 0x128);
          sVar14 = (long)plVar15 - (long)pAVar2;
          if (pAVar2 == this + 0x140) {
            pvVar6 = _malloc(sVar14 * 2);
            if (pvVar6 == (void *)0x0) goto LAB_100006736;
            _memmove(pvVar6,pAVar2,sVar14);
            *(void **)(this + 0x128) = pvVar6;
          }
          else {
            pvVar6 = _realloc(pAVar2,sVar14 * 2);
            *(void **)(this + 0x128) = pvVar6;
            if (pvVar6 == (void *)0x0) {
LAB_100006736:
                    /* WARNING: Subroutine does not return */
              _abort();
            }
          }
          plVar15 = (long *)((long)pvVar6 + sVar14);
          *(void **)(this + 0x138) = (void *)((long)pvVar6 + ((long)sVar14 >> 2) * 8);
        }
        *(long **)(this + 0x130) = plVar15 + 1;
        *plVar15 = (long)pNVar5;
      }
      lVar13 = parseTemplateArgs(this,param_1 != (NameState *)0x0);
      if (lVar13 != 0) {
        if (param_1 != (NameState *)0x0) {
          param_1[1] = (NameState)0x1;
        }
        plVar15 = *(long **)(this + 0x1330);
        lVar11 = plVar15[1];
        if (lVar11 - 0xfd0U < 0xfffffffffffff010) {
          plVar8 = _malloc(0x1000);
          if (plVar8 == (long *)0x0) {
LAB_10000673b:
                    /* WARNING: Subroutine does not return */
            std::terminate();
          }
          *plVar8 = (long)plVar15;
          plVar8[1] = 0;
          *(long **)(this + 0x1330) = plVar8;
          lVar11 = 0;
          plVar15 = plVar8;
        }
        plVar15[1] = lVar11 + 0x20;
        *(undefined1 *)((long)plVar15 + lVar11 + 0x18) = 0x2d;
        *(ushort *)((long)plVar15 + lVar11 + 0x19) =
             *(ushort *)((long)plVar15 + lVar11 + 0x19) & 0xf000 | 0x540;
        *(undefined ***)((long)plVar15 + lVar11 + 0x10) = &PTR_hasRHSComponentSlow_1000254e8;
        *(Node **)((long)plVar15 + lVar11 + 0x20) = pNVar5;
        *(long *)((long)plVar15 + lVar11 + 0x28) = lVar13;
        return (Node *)((long)plVar15 + lVar11 + 0x10);
      }
    }
    return (Node *)0x0;
  }
  if (*pcVar1 == 'Z') {
    *(char **)this = pcVar1 + 1;
    local_40 = (Node *)parseEncoding(SUB81(this,0));
    if (local_40 == (Node *)0x0) {
      return (Node *)0x0;
    }
    pcVar1 = *(char **)this;
    pcVar4 = *(char **)(this + 8);
    if (pcVar1 == pcVar4) {
      return (Node *)0x0;
    }
    if (*pcVar1 != 'E') {
      return (Node *)0x0;
    }
    pcVar12 = pcVar1 + 1;
    *(char **)this = pcVar12;
    if ((pcVar12 != pcVar4) && (*pcVar12 == 's')) {
      *(char **)this = pcVar1 + 2;
      uVar3 = parse_discriminator(pcVar1 + 2,pcVar4);
      *(undefined8 *)this = uVar3;
      local_d8[0] = make<(anonymous_namespace)::itanium_demangle::NameType,char_const(&)[15]>
                              (this,"string literal");
      pNVar5 = make<(anonymous_namespace)::itanium_demangle::LocalName,(anonymous_namespace)::itanium_demangle::Node*&,(anonymous_namespace)::itanium_demangle::Node*&>
                         (this,&local_40,local_d8);
      return pNVar5;
    }
    SaveTemplateParams::SaveTemplateParams
              ((SaveTemplateParams *)local_d8,(AbstractManglingParser *)this);
    pcVar1 = *(char **)this;
    if ((pcVar1 == *(char **)(this + 8)) || (*pcVar1 != 'd')) {
      local_38 = (Node *)parseName(this,param_1);
      if (local_38 != (Node *)0x0) {
        uVar3 = parse_discriminator(*(char **)this,*(char **)(this + 8));
        *(undefined8 *)this = uVar3;
LAB_1000065e9:
        pNVar5 = make<(anonymous_namespace)::itanium_demangle::LocalName,(anonymous_namespace)::itanium_demangle::Node*&,(anonymous_namespace)::itanium_demangle::Node*&>
                           (this,&local_40,&local_38);
        goto LAB_100006601;
      }
    }
    else {
      *(char **)this = pcVar1 + 1;
      parseNumber(this,true);
      pcVar1 = *(char **)this;
      if ((pcVar1 != *(char **)(this + 8)) && (*pcVar1 == '_')) {
        *(char **)this = pcVar1 + 1;
        local_38 = (Node *)parseName(this,param_1);
        if (local_38 != (Node *)0x0) goto LAB_1000065e9;
      }
    }
    pNVar5 = (Node *)0x0;
LAB_100006601:
    SaveTemplateParams::~SaveTemplateParams((SaveTemplateParams *)local_d8);
    return pNVar5;
  }
  if (*pcVar1 != 'N') goto LAB_10000606e;
  pcVar12 = pcVar1 + 1;
  *(char **)this = pcVar12;
  uVar10 = 0;
  if (pcVar12 == pcVar4) {
LAB_1000061b0:
    if ((pcVar12 != pcVar4) && (*pcVar12 == 'V')) {
      pcVar12 = pcVar12 + 1;
      *(char **)this = pcVar12;
      uVar10 = uVar10 | 2;
    }
    if ((pcVar12 != pcVar4) && (*pcVar12 == 'K')) {
      pcVar12 = pcVar12 + 1;
      *(char **)this = pcVar12;
      uVar10 = uVar10 | 1;
    }
    if (param_1 != (NameState *)0x0) {
      *(uint *)(param_1 + 4) = uVar10;
    }
    if (pcVar12 == pcVar4) {
LAB_100006219:
      if (param_1 == (NameState *)0x0) goto LAB_100006229;
      lVar13 = 8;
      NVar9 = (NameState)0x0;
    }
    else if (*pcVar12 == 'O') {
      pcVar12 = pcVar12 + 1;
      *(char **)this = pcVar12;
      if (param_1 == (NameState *)0x0) goto LAB_100006229;
      NVar9 = (NameState)0x2;
      lVar13 = 8;
    }
    else {
      if (*pcVar12 != 'R') goto LAB_100006219;
      pcVar12 = pcVar12 + 1;
      *(char **)this = pcVar12;
      if (param_1 == (NameState *)0x0) goto LAB_100006229;
      NVar9 = (NameState)0x1;
      lVar13 = 8;
    }
  }
  else {
    if (*pcVar12 != 'H') {
      if (*pcVar12 == 'r') {
        pcVar12 = pcVar1 + 2;
        *(char **)this = pcVar12;
        uVar10 = 4;
      }
      goto LAB_1000061b0;
    }
    pcVar12 = pcVar1 + 2;
    *(char **)this = pcVar12;
    if (param_1 == (NameState *)0x0) goto LAB_100006229;
    NVar9 = (NameState)0x1;
    lVar13 = 0x18;
  }
  param_1[lVar13] = NVar9;
LAB_100006229:
  pNVar5 = (Node *)0x0;
LAB_100006230:
  if ((pcVar12 != pcVar4) && (*pcVar12 == 'E')) {
    *(char **)this = pcVar12 + 1;
    if (pNVar5 == (Node *)0x0) {
      return (Node *)0x0;
    }
    if (*(long *)(this + 0x128) == *(long *)(this + 0x130)) {
      return (Node *)0x0;
    }
    *(long *)(this + 0x130) = *(long *)(this + 0x130) + -8;
    return pNVar5;
  }
  if (param_1 != (NameState *)0x0) {
    param_1[1] = (NameState)0x0;
  }
  if (pcVar4 == pcVar12) {
LAB_100006290:
    pMVar7 = (ModuleName *)0x0;
switchD_100006268_caseD_45:
    pNVar5 = (Node *)parseUnqualifiedName(this,param_1,pNVar5,pMVar7);
    goto LAB_1000062a0;
  }
  pMVar7 = (ModuleName *)0x0;
  switch(*pcVar12) {
  case 'D':
    if (((ulong)((long)pcVar4 - (long)pcVar12) < 2) || ((byte)(pcVar12[1] | 0x20U) != 0x74))
    goto LAB_100006290;
    if (pNVar5 != (Node *)0x0) {
      return (Node *)0x0;
    }
    pNVar5 = (Node *)parseDecltype(this);
    break;
  default:
    goto switchD_100006268_caseD_45;
  case 'I':
    if (pNVar5 == (Node *)0x0) {
      return (Node *)0x0;
    }
    lVar13 = parseTemplateArgs(this,param_1 != (NameState *)0x0);
    if (lVar13 == 0) {
      return (Node *)0x0;
    }
    if (pNVar5[8] == (Node)0x2d) {
      return (Node *)0x0;
    }
    if (param_1 != (NameState *)0x0) {
      param_1[1] = (NameState)0x1;
    }
    plVar15 = *(long **)(this + 0x1330);
    lVar11 = plVar15[1];
    plVar8 = plVar15;
    if (lVar11 - 0xfd0U < 0xfffffffffffff010) {
      plVar8 = _malloc(0x1000);
      if (plVar8 == (long *)0x0) goto LAB_10000673b;
      *plVar8 = (long)plVar15;
      plVar8[1] = 0;
      *(long **)(this + 0x1330) = plVar8;
      lVar11 = 0;
    }
    plVar8[1] = lVar11 + 0x20;
    *(undefined1 *)((long)plVar8 + lVar11 + 0x18) = 0x2d;
    *(ushort *)((long)plVar8 + lVar11 + 0x19) =
         *(ushort *)((long)plVar8 + lVar11 + 0x19) & 0xf000 | 0x540;
    *(undefined ***)((long)plVar8 + lVar11 + 0x10) = &PTR_hasRHSComponentSlow_1000254e8;
    *(Node **)((long)plVar8 + lVar11 + 0x20) = pNVar5;
    pNVar5 = (Node *)((long)plVar8 + lVar11 + 0x10);
    *(long *)((long)plVar8 + lVar11 + 0x28) = lVar13;
    goto LAB_1000062ac;
  case 'S':
    if ((1 < (ulong)((long)pcVar4 - (long)pcVar12)) && (pcVar12[1] == 't')) {
      *(char **)this = pcVar12 + 2;
      plVar15 = *(long **)(this + 0x1330);
      lVar13 = plVar15[1];
      plVar8 = plVar15;
      if (lVar13 - 0xfd0U < 0xfffffffffffff010) {
        plVar8 = _malloc(0x1000);
        if (plVar8 == (long *)0x0) goto LAB_10000673b;
        *plVar8 = (long)plVar15;
        plVar8[1] = 0;
        *(long **)(this + 0x1330) = plVar8;
        lVar13 = 0;
      }
      plVar8[1] = lVar13 + 0x20;
      pMVar7 = (ModuleName *)((long)plVar8 + lVar13 + 0x10);
      *(undefined1 *)((long)plVar8 + lVar13 + 0x18) = 8;
      *(ushort *)((long)plVar8 + lVar13 + 0x19) =
           *(ushort *)((long)plVar8 + lVar13 + 0x19) & 0xf000 | 0x540;
      *(undefined ***)((long)plVar8 + lVar13 + 0x10) = &PTR_hasRHSComponentSlow_1000233e0;
      *(char **)((long)plVar8 + lVar13 + 0x20) = "std";
      *(undefined8 *)((long)plVar8 + lVar13 + 0x28) = 3;
      goto LAB_100006521;
    }
    pMVar7 = (ModuleName *)parseSubstitution(this);
    if (pMVar7 == (ModuleName *)0x0) {
      return (Node *)0x0;
    }
    if (pMVar7[8] == (ModuleName)0x1b) goto switchD_100006268_caseD_45;
LAB_100006521:
    if (pNVar5 != (Node *)0x0) {
      return (Node *)0x0;
    }
    pcVar12 = *(char **)this;
    pcVar4 = *(char **)(this + 8);
    pNVar5 = (Node *)pMVar7;
    goto LAB_100006230;
  case 'T':
    if (pNVar5 != (Node *)0x0) {
      return (Node *)0x0;
    }
    pNVar5 = (Node *)parseTemplateParam(this);
  }
LAB_1000062a0:
  if (pNVar5 == (Node *)0x0) {
    return (Node *)0x0;
  }
LAB_1000062ac:
  plVar15 = *(long **)(this + 0x130);
  if (plVar15 == *(long **)(this + 0x138)) {
    pAVar2 = *(AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,(anonymous_namespace)::DefaultAllocator>
               **)(this + 0x128);
    sVar14 = (long)plVar15 - (long)pAVar2;
    if (pAVar2 == this + 0x140) {
      pvVar6 = _malloc(sVar14 * 2);
      if (pvVar6 == (void *)0x0) goto LAB_100006736;
      _memmove(pvVar6,pAVar2,sVar14);
      *(void **)(this + 0x128) = pvVar6;
    }
    else {
      pvVar6 = _realloc(pAVar2,sVar14 * 2);
      *(void **)(this + 0x128) = pvVar6;
      if (pvVar6 == (void *)0x0) goto LAB_100006736;
    }
    plVar15 = (long *)((long)pvVar6 + sVar14);
    *(void **)(this + 0x138) = (void *)((long)pvVar6 + ((long)sVar14 >> 2) * 8);
  }
  *(long **)(this + 0x130) = plVar15 + 1;
  *plVar15 = (long)pNVar5;
  pcVar12 = *(char **)this;
  pcVar1 = *(char **)(this + 8);
  pcVar4 = pcVar12;
  if (pcVar12 != pcVar1) {
    pcVar4 = pcVar1;
    if (*pcVar12 == 'M') {
      pcVar12 = pcVar12 + 1;
      *(char **)this = pcVar12;
    }
  }
  goto LAB_100006230;
}

