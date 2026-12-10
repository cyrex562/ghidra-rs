
/* DWARF original prototype: void SaveTemplateParams(SaveTemplateParams * this,
   AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
   * TheParser) */

void __thiscall
anon_unknown.dwarf_34aa::itanium_demangle::
AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
::SaveTemplateParams::SaveTemplateParams
          (SaveTemplateParams *this,
          AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
          *TheParser)

{
  Node **__ptr;
  PODSmallVector<(anonymous_namespace)::itanium_demangle::Node_*,_8UL> **ppPVar1;
  Node **__src;
  PODSmallVector<(anonymous_namespace)::itanium_demangle::Node_*,_8UL> **ppPVar2;
  Node **ppNVar3;
  Node **ppNVar4;
  PODSmallVector<(anonymous_namespace)::itanium_demangle::Node_*,_8UL> **__dest;
  TemplateParamList *pTVar5;
  
  ppPVar2 = (TheParser->TemplateParams).Inline;
  __dest = (this->OldParams).Inline;
  (this->OldParams).Inline[1] =
       (PODSmallVector<(anonymous_namespace)::itanium_demangle::Node_*,_8UL> *)0x0;
  *__dest = (PODSmallVector<(anonymous_namespace)::itanium_demangle::Node_*,_8UL> *)0x0;
  this->Parser = TheParser;
  (this->OldParams).First = __dest;
  ppNVar4 = (this->OldOuterParams).Inline;
  (this->OldOuterParams).Inline[1] = (Node *)0x0;
  *ppNVar4 = (Node *)0x0;
  (this->OldParams).Inline[3] =
       (PODSmallVector<(anonymous_namespace)::itanium_demangle::Node_*,_8UL> *)0x0;
  (this->OldParams).Inline[2] =
       (PODSmallVector<(anonymous_namespace)::itanium_demangle::Node_*,_8UL> *)0x0;
  (this->OldOuterParams).Inline[3] = (Node *)0x0;
  (this->OldOuterParams).Inline[2] = (Node *)0x0;
  (this->OldOuterParams).Inline[5] = (Node *)0x0;
  (this->OldOuterParams).Inline[4] = (Node *)0x0;
  (this->OldOuterParams).Inline[7] = (Node *)0x0;
  (this->OldOuterParams).Inline[6] = (Node *)0x0;
  ppPVar1 = (TheParser->TemplateParams).First;
  pTVar5 = &this->OldOuterParams;
  pTVar5->First = ppNVar4;
  (this->OldParams).Last = __dest;
  (this->OldParams).Cap =
       (PODSmallVector<(anonymous_namespace)::itanium_demangle::Node_*,_8UL> **)pTVar5;
  (this->OldOuterParams).Last = ppNVar4;
  (this->OldOuterParams).Cap = (Node **)(this + 1);
  if (ppPVar1 == ppPVar2) {
                    /* Unresolved local var:
                       pair<(anonymous_namespace)::itanium_demangle::PODSmallVector<(anonymous_namespace)::itanium_demangle::Node_*,_8UL>_**,_(anonymous_namespace)::itanium_demangle::PODSmallVector<(anonymous_namespace)::itanium_demangle::Node_*,_8UL>_**>
                       __range@[???]
                       Unresolved local var: size_t __n@[???]
                       Unresolved local var: size_t __count@[???] */
    memmove(__dest,ppPVar1,(long)(TheParser->TemplateParams).Last - (long)ppPVar1);
    ppPVar2 = (TheParser->TemplateParams).First;
    __ptr = (this->OldOuterParams).First;
    (this->OldParams).Last =
         (PODSmallVector<(anonymous_namespace)::itanium_demangle::Node_*,_8UL> **)
         ((long)__dest + ((long)(TheParser->TemplateParams).Last - (long)ppPVar2));
    (TheParser->TemplateParams).Last = ppPVar2;
  }
  else {
    (this->OldParams).First = ppPVar1;
    ppPVar1 = (TheParser->TemplateParams).Last;
    (this->OldParams).Cap = (TheParser->TemplateParams).Cap;
    (this->OldParams).Last = ppPVar1;
    (TheParser->TemplateParams).First = ppPVar2;
    (TheParser->TemplateParams).Last = ppPVar2;
    (TheParser->TemplateParams).Cap =
         (PODSmallVector<(anonymous_namespace)::itanium_demangle::Node_*,_8UL> **)
         &TheParser->ForwardTemplateRefs;
    __ptr = ppNVar4;
  }
  __src = (TheParser->OuterTemplateParams).First;
  ppNVar3 = (TheParser->OuterTemplateParams).Inline;
  if (__src == ppNVar3) {
    if (__ptr != ppNVar4) {
      free(__ptr);
      (this->OldOuterParams).First = ppNVar4;
      (this->OldOuterParams).Last = ppNVar4;
      __src = (TheParser->OuterTemplateParams).First;
      (this->OldOuterParams).Cap = (Node **)(this + 1);
      __ptr = ppNVar4;
    }
                    /* Unresolved local var:
                       pair<(anonymous_namespace)::itanium_demangle::Node_**,_(anonymous_namespace)::itanium_demangle::Node_**>
                       __range@[???]
                       Unresolved local var: size_t __n@[???]
                       Unresolved local var: size_t __count@[???] */
    memmove(__ptr,__src,(long)(TheParser->OuterTemplateParams).Last - (long)__src);
    ppNVar4 = (TheParser->OuterTemplateParams).First;
    (this->OldOuterParams).Last =
         (Node **)((long)(TheParser->OuterTemplateParams).Last +
                  ((long)(this->OldOuterParams).First - (long)ppNVar4));
    (TheParser->OuterTemplateParams).Last = ppNVar4;
    TheParser = this->Parser;
    ppPVar2 = (TheParser->TemplateParams).First;
    ppNVar3 = (TheParser->OuterTemplateParams).First;
  }
  else {
    pTVar5->First = __src;
    if (__ptr == ppNVar4) {
      ppNVar4 = (TheParser->OuterTemplateParams).Last;
      (this->OldOuterParams).Cap = (TheParser->OuterTemplateParams).Cap;
      (this->OldOuterParams).Last = ppNVar4;
      (TheParser->OuterTemplateParams).First = ppNVar3;
      (TheParser->OuterTemplateParams).Last = ppNVar3;
      (TheParser->OuterTemplateParams).Cap = (Node **)&TheParser->TemplateParams;
    }
    else {
                    /* Unresolved local var: Node * * __t@[???] */
                    /* Unresolved local var: Node * * __t@[DW_OP_reg0(x0)] */
      (TheParser->OuterTemplateParams).First = __ptr;
      ppNVar4 = (this->OldOuterParams).Last;
      (this->OldOuterParams).Last = (TheParser->OuterTemplateParams).Last;
                    /* Unresolved local var: Node * * __t@[???] */
      (TheParser->OuterTemplateParams).Last = ppNVar4;
      ppNVar4 = (this->OldOuterParams).Cap;
      (this->OldOuterParams).Cap = (TheParser->OuterTemplateParams).Cap;
      ppNVar3 = (TheParser->OuterTemplateParams).First;
      (TheParser->OuterTemplateParams).Cap = ppNVar4;
      (TheParser->OuterTemplateParams).Last = ppNVar3;
    }
  }
  (TheParser->TemplateParams).Last = ppPVar2;
  (TheParser->OuterTemplateParams).Last = ppNVar3;
  return;
}

