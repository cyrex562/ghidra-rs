
/* (anonymous namespace)::itanium_demangle::AbstractManglingParser<(anonymous
   namespace)::itanium_demangle::ManglingParser<(anonymous namespace)::DefaultAllocator>, (anonymous
   namespace)::DefaultAllocator>::parseTemplateArg() */

long __thiscall
(anonymous_namespace)::itanium_demangle::
AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,(anonymous_namespace)::DefaultAllocator>
::parseTemplateArg(AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,(anonymous_namespace)::DefaultAllocator>
                   *this)

{
  char cVar1;
  AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,(anonymous_namespace)::DefaultAllocator>
  *pAVar2;
  char *pcVar3;
  long lVar4;
  void *pvVar5;
  char *pcVar6;
  long lVar7;
  long *plVar8;
  long lVar9;
  int iVar10;
  long *plVar11;
  size_t sVar12;
  undefined1 auVar13 [16];
  
  pcVar3 = *(char **)this;
  pcVar6 = *(char **)(this + 8);
  if (pcVar6 == pcVar3) goto switchD_1000067e3_caseD_2;
  switch((int)*pcVar3 - 0x4aU >> 1 | (uint)(((int)*pcVar3 - 0x4aU & 1) != 0) << 0x1f) {
  case 0:
    pcVar3 = pcVar3 + 1;
    *(char **)this = pcVar3;
    lVar9 = *(long *)(this + 0x18);
    lVar7 = *(long *)(this + 0x10);
    while ((pcVar3 == pcVar6 || (*pcVar3 != 'E'))) {
      lVar4 = parseTemplateArg(this);
      if (lVar4 == 0) {
        return 0;
      }
      plVar11 = *(long **)(this + 0x18);
      if (plVar11 == *(long **)(this + 0x20)) {
        pAVar2 = *(AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,(anonymous_namespace)::DefaultAllocator>
                   **)(this + 0x10);
        sVar12 = (long)plVar11 - (long)pAVar2;
        if (pAVar2 == this + 0x28) {
          pvVar5 = _malloc(sVar12 * 2);
          if (pvVar5 == (void *)0x0) {
LAB_100006ae5:
                    /* WARNING: Subroutine does not return */
            _abort();
          }
          _memmove(pvVar5,pAVar2,sVar12);
          *(void **)(this + 0x10) = pvVar5;
        }
        else {
          pvVar5 = _realloc(pAVar2,sVar12 * 2);
          *(void **)(this + 0x10) = pvVar5;
          if (pvVar5 == (void *)0x0) goto LAB_100006ae5;
        }
        plVar11 = (long *)((long)pvVar5 + sVar12);
        *(void **)(this + 0x20) = (void *)((long)pvVar5 + ((long)sVar12 >> 2) * 8);
      }
      *(long **)(this + 0x18) = plVar11 + 1;
      *plVar11 = lVar4;
      pcVar6 = *(char **)(this + 8);
      pcVar3 = *(char **)this;
    }
    *(char **)this = pcVar3 + 1;
    auVar13 = popTrailingNodeArray(this,lVar9 - lVar7 >> 3);
    plVar11 = *(long **)(this + 0x1330);
    lVar9 = plVar11[1];
    plVar8 = plVar11;
    if (lVar9 - 0xfd0U < 0xfffffffffffff010) {
      plVar8 = _malloc(0x1000);
      if (plVar8 == (long *)0x0) {
LAB_100006aea:
                    /* WARNING: Subroutine does not return */
        std::terminate();
      }
      *plVar8 = (long)plVar11;
      plVar8[1] = 0;
      *(long **)(this + 0x1330) = plVar8;
      lVar9 = 0;
    }
    plVar8[1] = lVar9 + 0x20;
    *(undefined1 *)((long)plVar8 + lVar9 + 0x18) = 0x29;
    *(ushort *)((long)plVar8 + lVar9 + 0x19) =
         *(ushort *)((long)plVar8 + lVar9 + 0x19) & 0xf000 | 0x540;
    *(undefined ***)((long)plVar8 + lVar9 + 0x10) = &PTR_hasRHSComponentSlow_100025560;
    *(long *)((long)plVar8 + lVar9 + 0x20) = auVar13._0_8_;
    *(long *)((long)plVar8 + lVar9 + 0x28) = auVar13._8_8_;
    return (long)plVar8 + lVar9 + 0x10;
  case 1:
    if (((ulong)((long)pcVar6 - (long)pcVar3) < 2) || (pcVar3[1] != 'Z')) {
      lVar9 = parseExprPrimary(this);
      return lVar9;
    }
    *(char **)this = pcVar3 + 2;
    lVar9 = parseEncoding(SUB81(this,0));
    if (lVar9 == 0) {
      return 0;
    }
    pcVar6 = *(char **)this;
    if (pcVar6 == *(char **)(this + 8)) {
      return 0;
    }
    cVar1 = *pcVar6;
    break;
  case 5:
    if (*pcVar3 == 'T') {
      iVar10 = 0;
      if (1 < (ulong)((long)pcVar6 - (long)pcVar3)) {
        iVar10 = (int)pcVar3[1];
      }
      pcVar6 = _memchr("yptnk",iVar10,5);
      if (pcVar6 != (char *)0x0 && pcVar6 != "") {
        lVar9 = parseTemplateParamDecl(this,(PODSmallVector *)0x0);
        if (lVar9 == 0) {
          return 0;
        }
        lVar7 = parseTemplateArg(this);
        if (lVar7 == 0) {
          return 0;
        }
        plVar11 = *(long **)(this + 0x1330);
        lVar4 = plVar11[1];
        plVar8 = plVar11;
        if (lVar4 - 0xfd0U < 0xfffffffffffff010) {
          plVar8 = _malloc(0x1000);
          if (plVar8 == (long *)0x0) goto LAB_100006aea;
          *plVar8 = (long)plVar11;
          plVar8[1] = 0;
          *(long **)(this + 0x1330) = plVar8;
          lVar4 = 0;
        }
        plVar8[1] = lVar4 + 0x20;
        *(undefined1 *)((long)plVar8 + lVar4 + 0x18) = 0x22;
        *(ushort *)((long)plVar8 + lVar4 + 0x19) =
             *(ushort *)((long)plVar8 + lVar4 + 0x19) & 0xf000 | 0x540;
        *(undefined ***)((long)plVar8 + lVar4 + 0x10) = &PTR_hasRHSComponentSlow_1000255d8;
        *(long *)((long)plVar8 + lVar4 + 0x20) = lVar9;
        *(long *)((long)plVar8 + lVar4 + 0x28) = lVar7;
        return (long)plVar8 + lVar4 + 0x10;
      }
    }
  default:
switchD_1000067e3_caseD_2:
    lVar9 = parseType(this);
    return lVar9;
  case 7:
    *(char **)this = pcVar3 + 1;
    lVar9 = parseExpr(this);
    if (lVar9 == 0) {
      return 0;
    }
    pcVar6 = *(char **)this;
    if (pcVar6 == *(char **)(this + 8)) {
      return 0;
    }
    cVar1 = *pcVar6;
  }
  if (cVar1 == 'E') {
    *(char **)this = pcVar6 + 1;
    return lVar9;
  }
  return 0;
}

