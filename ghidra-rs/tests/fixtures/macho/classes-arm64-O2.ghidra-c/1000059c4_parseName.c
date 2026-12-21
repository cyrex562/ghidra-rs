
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
  byte *pbVar2;
  char *pcVar3;
  char *pcVar4;
  byte bVar5;
  Node *pNVar6;
  undefined8 uVar7;
  undefined8 *puVar8;
  undefined8 *puVar9;
  ModuleName *pMVar10;
  byte *pbVar11;
  long lVar12;
  Node *pNVar13;
  long *plVar14;
  byte *pbVar15;
  NameState NVar16;
  uint uVar17;
  long lVar18;
  size_t sVar19;
  void *pvVar20;
  AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,(anonymous_namespace)::DefaultAllocator>
  *pAVar21;
  Node *local_110;
  Node *local_108 [19];
  Node *local_70 [2];
  
  pbVar2 = *(byte **)this;
  pbVar15 = *(byte **)(this + 8);
  if (pbVar15 == pbVar2) {
LAB_100005a40:
    local_108[0] = (Node *)((ulong)local_108[0] & 0xffffffffffffff00);
    pNVar6 = (Node *)parseUnscopedName(this,param_1,(bool *)local_108);
    if (pNVar6 == (Node *)0x0) {
      return (Node *)0x0;
    }
    if ((*(char **)(this + 8) == *(char **)this) || (**(char **)this != 'I')) {
      pNVar13 = (Node *)0x0;
      if (local_108[0]._0_1_ == (SaveTemplateParams)0x0) {
        pNVar13 = pNVar6;
      }
      return pNVar13;
    }
    if (((ulong)local_108[0] & 1) == 0) {
      plVar14 = *(long **)(this + 0x130);
      if (plVar14 == *(long **)(this + 0x138)) {
        pAVar21 = *(AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,(anonymous_namespace)::DefaultAllocator>
                    **)(this + 0x128);
        sVar19 = (long)plVar14 - (long)pAVar21;
        if (pAVar21 == this + 0x140) {
          pvVar20 = _malloc(sVar19 * 2);
          if (pvVar20 == (void *)0x0) goto LAB_10000609c;
          _memmove(pvVar20,pAVar21,sVar19);
          *(void **)(this + 0x128) = pvVar20;
        }
        else {
          pvVar20 = _realloc(pAVar21,sVar19 * 2);
          *(void **)(this + 0x128) = pvVar20;
          if (pvVar20 == (void *)0x0) {
LAB_10000609c:
                    /* WARNING: Subroutine does not return */
            _abort();
          }
        }
        plVar14 = (long *)((long)pvVar20 + sVar19);
        *(void **)(this + 0x138) = (void *)((long)pvVar20 + ((long)sVar19 >> 2) * 8);
      }
      *plVar14 = (long)pNVar6;
      *(long **)(this + 0x130) = plVar14 + 1;
    }
    lVar18 = parseTemplateArgs(this,param_1 != (NameState *)0x0);
    if (lVar18 == 0) {
      return (Node *)0x0;
    }
    if (param_1 != (NameState *)0x0) {
      param_1[1] = (NameState)0x1;
    }
    puVar8 = *(undefined8 **)(this + 0x1328);
    lVar12 = *(long *)((long)puVar8 + 8);
    if (lVar12 - 0xfd0U < 0xfffffffffffff00f || lVar12 == -0x21) {
      puVar9 = _malloc(0x1000);
      if (puVar9 == (void *)0x0) {
LAB_1000060a0:
                    /* WARNING: Subroutine does not return */
        std::terminate();
      }
      lVar12 = 0;
      *puVar9 = puVar8;
      puVar9[1] = 0;
      *(undefined8 **)(this + 0x1328) = puVar9;
      puVar8 = puVar9;
    }
    *(long *)((long)puVar8 + 8) = lVar12 + 0x20;
    pNVar13 = (Node *)((long)puVar8 + lVar12 + 0x10);
    *(undefined ***)pNVar13 = &PTR_hasRHSComponentSlow_10002e4d8;
    *(undefined1 *)((long)puVar8 + lVar12 + 0x18) = 0x2d;
    *(ushort *)((long)puVar8 + lVar12 + 0x19) =
         *(ushort *)((long)puVar8 + lVar12 + 0x19) & 0xf000 | 0x540;
    *(Node **)((long)puVar8 + lVar12 + 0x20) = pNVar6;
    *(long *)((long)puVar8 + lVar12 + 0x28) = lVar18;
    return pNVar13;
  }
  if (*pbVar2 == 0x5a) {
    *(byte **)this = pbVar2 + 1;
    local_70[0] = (Node *)parseEncoding(SUB81(this,0));
    if (local_70[0] == (Node *)0x0) {
      return (Node *)0x0;
    }
    pcVar3 = *(char **)this;
    pcVar4 = *(char **)(this + 8);
    if (pcVar3 == pcVar4) {
      return (Node *)0x0;
    }
    if (*pcVar3 != 'E') {
      return (Node *)0x0;
    }
    pcVar1 = pcVar3 + 1;
    *(char **)this = pcVar1;
    if ((pcVar1 != pcVar4) && (*pcVar1 == 's')) {
      *(char **)this = pcVar3 + 2;
      uVar7 = parse_discriminator(pcVar3 + 2,pcVar4);
      *(undefined8 *)this = uVar7;
      local_108[0] = make<(anonymous_namespace)::itanium_demangle::NameType,char_const(&)[15]>
                               (this,"string literal");
      pNVar6 = make<(anonymous_namespace)::itanium_demangle::LocalName,(anonymous_namespace)::itanium_demangle::Node*&,(anonymous_namespace)::itanium_demangle::Node*&>
                         (this,local_70,local_108);
      return pNVar6;
    }
    SaveTemplateParams::SaveTemplateParams
              ((SaveTemplateParams *)local_108,(AbstractManglingParser *)this);
    pcVar3 = *(char **)this;
    if ((pcVar3 == *(char **)(this + 8)) || (*pcVar3 != 'd')) {
      local_110 = (Node *)parseName(this,param_1);
      if (local_110 != (Node *)0x0) {
        uVar7 = parse_discriminator(*(char **)this,*(char **)(this + 8));
        *(undefined8 *)this = uVar7;
LAB_100005f68:
        pNVar6 = make<(anonymous_namespace)::itanium_demangle::LocalName,(anonymous_namespace)::itanium_demangle::Node*&,(anonymous_namespace)::itanium_demangle::Node*&>
                           (this,local_70,&local_110);
        goto LAB_100005f84;
      }
    }
    else {
      *(char **)this = pcVar3 + 1;
      parseNumber(this,true);
      pcVar3 = *(char **)this;
      if ((pcVar3 != *(char **)(this + 8)) && (*pcVar3 == '_')) {
        *(char **)this = pcVar3 + 1;
        local_110 = (Node *)parseName(this,param_1);
        if (local_110 != (Node *)0x0) goto LAB_100005f68;
      }
    }
    pNVar6 = (Node *)0x0;
LAB_100005f84:
    SaveTemplateParams::~SaveTemplateParams((SaveTemplateParams *)local_108);
    return pNVar6;
  }
  if (*pbVar2 != 0x4e) goto LAB_100005a40;
  pbVar11 = pbVar2 + 1;
  *(byte **)this = pbVar11;
  if (pbVar11 == pbVar15) {
LAB_100005b68:
    uVar17 = 0;
LAB_100005b6c:
    if ((pbVar11 != pbVar15) && (*pbVar11 == 0x56)) {
      pbVar11 = pbVar11 + 1;
      *(byte **)this = pbVar11;
      uVar17 = uVar17 | 2;
    }
    if ((pbVar11 != pbVar15) && (*pbVar11 == 0x4b)) {
      pbVar11 = pbVar11 + 1;
      *(byte **)this = pbVar11;
      uVar17 = uVar17 | 1;
    }
    if (param_1 != (NameState *)0x0) {
      *(uint *)(param_1 + 4) = uVar17;
    }
    if (pbVar11 == pbVar15) {
LAB_100005bfc:
      if (param_1 == (NameState *)0x0) goto LAB_100005c0c;
      NVar16 = (NameState)0x0;
    }
    else if (*pbVar11 == 0x4f) {
      pbVar11 = pbVar11 + 1;
      *(byte **)this = pbVar11;
      if (param_1 == (NameState *)0x0) goto LAB_100005c0c;
      NVar16 = (NameState)0x2;
    }
    else {
      if (*pbVar11 != 0x52) goto LAB_100005bfc;
      pbVar11 = pbVar11 + 1;
      *(byte **)this = pbVar11;
      if (param_1 == (NameState *)0x0) goto LAB_100005c0c;
      NVar16 = (NameState)0x1;
    }
    lVar18 = 8;
  }
  else {
    if (*pbVar11 != 0x48) {
      if (*pbVar11 != 0x72) goto LAB_100005b68;
      pbVar11 = pbVar2 + 2;
      *(byte **)this = pbVar11;
      uVar17 = 4;
      goto LAB_100005b6c;
    }
    pbVar11 = pbVar2 + 2;
    *(byte **)this = pbVar11;
    if (param_1 == (NameState *)0x0) goto LAB_100005c0c;
    NVar16 = (NameState)0x1;
    lVar18 = 0x18;
  }
  param_1[lVar18] = NVar16;
LAB_100005c0c:
  pNVar6 = (Node *)0x0;
  do {
    while( true ) {
      if ((pbVar11 != pbVar15) && (*pbVar11 == 0x45)) {
        *(byte **)this = pbVar11 + 1;
        if (pNVar6 == (Node *)0x0) {
          return (Node *)0x0;
        }
        if (*(long *)(this + 0x128) == *(long *)(this + 0x130)) {
          return (Node *)0x0;
        }
        *(long *)(this + 0x130) = *(long *)(this + 0x130) + -8;
        return pNVar6;
      }
      if (param_1 != (NameState *)0x0) {
        param_1[1] = (NameState)0x0;
      }
      pMVar10 = (ModuleName *)0x0;
      if (pbVar15 == pbVar11) goto LAB_100005e04;
      bVar5 = *pbVar11;
      if (bVar5 < 0x53) break;
      if (bVar5 != 0x53) {
        if (bVar5 != 0x54) goto LAB_100005e04;
        if (pNVar6 != (Node *)0x0) {
          return (Node *)0x0;
        }
        pNVar13 = (Node *)parseTemplateParam(this);
LAB_100005e14:
        if (pNVar13 == (Node *)0x0) {
          return (Node *)0x0;
        }
        goto LAB_100005e1c;
      }
      if (((ulong)((long)pbVar15 - (long)pbVar11) < 2) || (pbVar11[1] != 0x74)) {
        pMVar10 = (ModuleName *)parseSubstitution(this);
        if (pMVar10 == (ModuleName *)0x0) {
          return (Node *)0x0;
        }
        if (pMVar10[8] == (ModuleName)0x1b) goto LAB_100005e04;
      }
      else {
        *(byte **)this = pbVar11 + 2;
        pvVar20 = *(void **)(this + 0x1328);
        lVar18 = *(long *)((long)pvVar20 + 8);
        puVar8 = pvVar20;
        if (lVar18 - 0xfd0U < 0xfffffffffffff00f || lVar18 == -0x21) {
          puVar8 = _malloc(0x1000);
          if (puVar8 == (void *)0x0) goto LAB_1000060a0;
          lVar18 = 0;
          *puVar8 = pvVar20;
          puVar8[1] = 0;
          *(undefined8 **)(this + 0x1328) = puVar8;
        }
        *(long *)((long)puVar8 + 8) = lVar18 + 0x20;
        pMVar10 = (ModuleName *)((long)puVar8 + lVar18 + 0x10);
        *(undefined ***)pMVar10 = &PTR_hasRHSComponentSlow_10002c3d8;
        *(undefined1 *)((long)puVar8 + lVar18 + 0x18) = 8;
        *(ushort *)((long)puVar8 + lVar18 + 0x19) =
             *(ushort *)((long)puVar8 + lVar18 + 0x19) & 0xf000 | 0x540;
        *(char **)((long)puVar8 + lVar18 + 0x20) = "std";
        *(undefined8 *)((long)puVar8 + lVar18 + 0x28) = 3;
      }
      if (pNVar6 != (Node *)0x0) {
        return (Node *)0x0;
      }
      pbVar11 = *(byte **)this;
      pbVar15 = *(byte **)(this + 8);
      pNVar6 = (Node *)pMVar10;
    }
    if (bVar5 == 0x44) {
      if ((1 < (ulong)((long)pbVar15 - (long)pbVar11)) && ((pbVar11[1] | 0x20) == 0x74)) {
        if (pNVar6 != (Node *)0x0) {
          return (Node *)0x0;
        }
        pNVar13 = (Node *)parseDecltype(this);
        goto LAB_100005e14;
      }
      pMVar10 = (ModuleName *)0x0;
LAB_100005e04:
      pNVar13 = (Node *)parseUnqualifiedName(this,param_1,pNVar6,pMVar10);
      goto LAB_100005e14;
    }
    if (bVar5 != 0x49) goto LAB_100005e04;
    if (pNVar6 == (Node *)0x0) {
      return (Node *)0x0;
    }
    lVar18 = parseTemplateArgs(this,param_1 != (NameState *)0x0);
    if (lVar18 == 0) {
      return (Node *)0x0;
    }
    if (pNVar6[8] == (Node)0x2d) {
      return (Node *)0x0;
    }
    if (param_1 != (NameState *)0x0) {
      param_1[1] = (NameState)0x1;
    }
    pvVar20 = *(void **)(this + 0x1328);
    lVar12 = *(long *)((long)pvVar20 + 8);
    puVar8 = pvVar20;
    if (lVar12 - 0xfd0U < 0xfffffffffffff00f || lVar12 == -0x21) {
      puVar8 = _malloc(0x1000);
      if (puVar8 == (void *)0x0) goto LAB_1000060a0;
      lVar12 = 0;
      *puVar8 = pvVar20;
      puVar8[1] = 0;
      *(undefined8 **)(this + 0x1328) = puVar8;
    }
    *(long *)((long)puVar8 + 8) = lVar12 + 0x20;
    pNVar13 = (Node *)((long)puVar8 + lVar12 + 0x10);
    *(undefined ***)pNVar13 = &PTR_hasRHSComponentSlow_10002e4d8;
    *(undefined1 *)((long)puVar8 + lVar12 + 0x18) = 0x2d;
    *(ushort *)((long)puVar8 + lVar12 + 0x19) =
         *(ushort *)((long)puVar8 + lVar12 + 0x19) & 0xf000 | 0x540;
    *(Node **)((long)puVar8 + lVar12 + 0x20) = pNVar6;
    *(long *)((long)puVar8 + lVar12 + 0x28) = lVar18;
LAB_100005e1c:
    puVar8 = *(undefined8 **)(this + 0x130);
    if (puVar8 == *(undefined8 **)(this + 0x138)) {
      pAVar21 = *(AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,(anonymous_namespace)::DefaultAllocator>
                  **)(this + 0x128);
      sVar19 = (long)puVar8 - (long)pAVar21;
      if (pAVar21 == this + 0x140) {
        pvVar20 = _malloc(sVar19 * 2);
        if (pvVar20 == (void *)0x0) goto LAB_10000609c;
        _memmove(pvVar20,pAVar21,sVar19);
        *(void **)(this + 0x128) = pvVar20;
      }
      else {
        pvVar20 = _realloc(pAVar21,sVar19 * 2);
        *(void **)(this + 0x128) = pvVar20;
        if (pvVar20 == (void *)0x0) goto LAB_10000609c;
      }
      puVar8 = (undefined8 *)((long)pvVar20 + sVar19);
      *(void **)(this + 0x138) = (void *)((long)pvVar20 + ((long)sVar19 >> 2) * 8);
    }
    *puVar8 = pNVar13;
    *(undefined8 **)(this + 0x130) = puVar8 + 1;
    pbVar11 = *(byte **)this;
    pbVar2 = *(byte **)(this + 8);
    pbVar15 = pbVar11;
    pNVar6 = pNVar13;
    if ((pbVar11 != pbVar2) && (pbVar15 = pbVar2, *pbVar11 == 0x4d)) {
      pbVar11 = pbVar11 + 1;
      *(byte **)this = pbVar11;
    }
  } while( true );
}

