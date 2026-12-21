
/* (anonymous namespace)::itanium_demangle::AbstractManglingParser<(anonymous
   namespace)::itanium_demangle::ManglingParser<(anonymous namespace)::DefaultAllocator>, (anonymous
   namespace)::DefaultAllocator>::parseTemplateArg() */

undefined8 * __thiscall
(anonymous_namespace)::itanium_demangle::
AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,(anonymous_namespace)::DefaultAllocator>
::parseTemplateArg(AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,(anonymous_namespace)::DefaultAllocator>
                   *this)

{
  uint uVar1;
  undefined8 *puVar2;
  long lVar3;
  void *pvVar4;
  char *pcVar5;
  long lVar6;
  int iVar7;
  undefined1 uVar8;
  long *plVar9;
  long lVar10;
  char *pcVar11;
  size_t sVar12;
  AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,(anonymous_namespace)::DefaultAllocator>
  *pAVar13;
  undefined1 auVar14 [16];
  
  pcVar5 = *(char **)this;
  pcVar11 = *(char **)(this + 8);
  if (pcVar11 != pcVar5) {
    uVar1 = (int)*pcVar5 - 0x4aU >> 1 | (int)*pcVar5 << 0x1f;
    if ((int)uVar1 < 5) {
      if (uVar1 == 0) {
        pcVar5 = pcVar5 + 1;
        *(char **)this = pcVar5;
        lVar10 = *(long *)(this + 0x10);
        lVar6 = *(long *)(this + 0x18);
        while ((pcVar5 == pcVar11 || (*pcVar5 != 'E'))) {
          lVar3 = parseTemplateArg(this);
          if (lVar3 == 0) {
            return (undefined8 *)0x0;
          }
          plVar9 = *(long **)(this + 0x18);
          if (plVar9 == *(long **)(this + 0x20)) {
            pAVar13 = *(AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,(anonymous_namespace)::DefaultAllocator>
                        **)(this + 0x10);
            sVar12 = (long)plVar9 - (long)pAVar13;
            if (pAVar13 == this + 0x28) {
              pvVar4 = _malloc(sVar12 * 2);
              if (pvVar4 == (void *)0x0) {
LAB_1000063c0:
                    /* WARNING: Subroutine does not return */
                _abort();
              }
              _memmove(pvVar4,pAVar13,sVar12);
              *(void **)(this + 0x10) = pvVar4;
            }
            else {
              pvVar4 = _realloc(pAVar13,sVar12 * 2);
              *(void **)(this + 0x10) = pvVar4;
              if (pvVar4 == (void *)0x0) goto LAB_1000063c0;
            }
            plVar9 = (long *)((long)pvVar4 + sVar12);
            *(void **)(this + 0x20) = (void *)((long)pvVar4 + ((long)sVar12 >> 2) * 8);
          }
          *plVar9 = lVar3;
          *(long **)(this + 0x18) = plVar9 + 1;
          pcVar11 = *(char **)(this + 8);
          pcVar5 = *(char **)this;
        }
        *(char **)this = pcVar5 + 1;
        auVar14 = popTrailingNodeArray(this,lVar6 - lVar10 >> 3);
        pvVar4 = *(void **)(this + 0x1328);
        lVar10 = *(long *)((long)pvVar4 + 8);
        puVar2 = pvVar4;
        if (lVar10 - 0xfd0U < 0xfffffffffffff00f || lVar10 == -0x21) {
          puVar2 = _malloc(0x1000);
          if (puVar2 == (void *)0x0) {
LAB_1000063c4:
                    /* WARNING: Subroutine does not return */
            std::terminate();
          }
          lVar10 = 0;
          *puVar2 = pvVar4;
          puVar2[1] = 0;
          *(undefined8 **)(this + 0x1328) = puVar2;
        }
        *(long *)((long)puVar2 + 8) = lVar10 + 0x20;
        puVar2 = (undefined8 *)((long)puVar2 + lVar10 + 0x10);
        *puVar2 = &PTR_hasRHSComponentSlow_10002e550;
        uVar8 = 0x29;
LAB_100006370:
        *(undefined1 *)(puVar2 + 1) = uVar8;
        *(ushort *)((long)puVar2 + 9) = *(ushort *)((long)puVar2 + 9) & 0xf000 | 0x540;
        *(undefined1 (*) [16])(puVar2 + 2) = auVar14;
        return puVar2;
      }
      if (uVar1 == 1) {
        if (((ulong)((long)pcVar11 - (long)pcVar5) < 2) || (pcVar5[1] != 'Z')) {
          puVar2 = (undefined8 *)parseExprPrimary(this);
          return puVar2;
        }
        *(char **)this = pcVar5 + 2;
        puVar2 = (undefined8 *)parseEncoding(SUB81(this,0));
joined_r0x000100006150:
        if (puVar2 != (undefined8 *)0x0) {
          pcVar5 = *(char **)this;
          if ((pcVar5 == *(char **)(this + 8)) || (*pcVar5 != 'E')) {
            puVar2 = (undefined8 *)0x0;
          }
          else {
            *(char **)this = pcVar5 + 1;
          }
        }
        return puVar2;
      }
    }
    else if (uVar1 == 5) {
      if (*pcVar5 == 'T') {
        if ((ulong)((long)pcVar11 - (long)pcVar5) < 2) {
          iVar7 = 0;
        }
        else {
          iVar7 = (int)pcVar5[1];
        }
        pcVar5 = _memchr("yptnk",iVar7,5);
        if ((pcVar5 != (char *)0x0) && (pcVar5 != "")) {
          lVar10 = parseTemplateParamDecl(this,(PODSmallVector *)0x0);
          if (lVar10 == 0) {
            return (undefined8 *)0x0;
          }
          lVar6 = parseTemplateArg(this);
          auVar14._8_8_ = lVar6;
          auVar14._0_8_ = lVar10;
          if (lVar6 == 0) {
            return (undefined8 *)0x0;
          }
          pvVar4 = *(void **)(this + 0x1328);
          lVar10 = *(long *)((long)pvVar4 + 8);
          puVar2 = pvVar4;
          if (lVar10 - 0xfd0U < 0xfffffffffffff00f || lVar10 == -0x21) {
            puVar2 = _malloc(0x1000);
            if (puVar2 == (void *)0x0) goto LAB_1000063c4;
            lVar10 = 0;
            *puVar2 = pvVar4;
            puVar2[1] = 0;
            *(undefined8 **)(this + 0x1328) = puVar2;
          }
          *(long *)((long)puVar2 + 8) = lVar10 + 0x20;
          puVar2 = (undefined8 *)((long)puVar2 + lVar10 + 0x10);
          *puVar2 = &PTR_hasRHSComponentSlow_10002e5c8;
          uVar8 = 0x22;
          goto LAB_100006370;
        }
      }
    }
    else if (uVar1 == 7) {
      *(char **)this = pcVar5 + 1;
      puVar2 = (undefined8 *)parseExpr();
      goto joined_r0x000100006150;
    }
  }
  puVar2 = (undefined8 *)parseType(this);
  return puVar2;
}

