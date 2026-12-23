
/* DWARF original prototype:
   AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
   * 
   ~AbstractManglingParser(AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
   * this) */

AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
* __thiscall
anon_unknown.dwarf_3519::itanium_demangle::
AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
::~AbstractManglingParser
          (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
           *this)

{
  BlockMeta *__ptr;
  DefaultAllocator *pDVar1;
  ForwardTemplateReference **__ptr_00;
  PODSmallVector<(anonymous_namespace)::itanium_demangle::Node_*,_8U> **__ptr_01;
  Node **ppNVar2;
  BlockMeta *pBVar3;
  BlockMeta **ppBVar4;
  
  ppBVar4 = &(this->ASTAllocator).Alloc.BlockList;
  pBVar3 = *ppBVar4;
  while (__ptr = pBVar3, __ptr != (BlockMeta *)0x0) {
                    /* Unresolved local var: BlockMeta * Tmp@[DW_OP_reg0(r0)] */
    pBVar3 = __ptr->Next;
    *ppBVar4 = pBVar3;
    if (__ptr != (BlockMeta *)&this->ASTAllocator) {
      free(__ptr);
      pBVar3 = *ppBVar4;
    }
  }
  (this->ASTAllocator).Alloc.InitialBuffer[0] = '\0';
  (this->ASTAllocator).Alloc.InitialBuffer[1] = '\0';
  (this->ASTAllocator).Alloc.InitialBuffer[2] = '\0';
  (this->ASTAllocator).Alloc.InitialBuffer[3] = '\0';
  pDVar1 = &this->ASTAllocator;
  (pDVar1->Alloc).InitialBuffer[4] = '\0';
  (pDVar1->Alloc).InitialBuffer[5] = '\0';
  (pDVar1->Alloc).InitialBuffer[6] = '\0';
  (pDVar1->Alloc).InitialBuffer[7] = '\0';
  __ptr_00 = (this->ForwardTemplateRefs).First;
  *ppBVar4 = (BlockMeta *)&this->ASTAllocator;
  if (__ptr_00 != (this->ForwardTemplateRefs).Inline) {
    free(__ptr_00);
  }
  __ptr_01 = (this->TemplateParams).First;
  if (__ptr_01 != (this->TemplateParams).Inline) {
    free(__ptr_01);
  }
  ppNVar2 = (this->OuterTemplateParams).First;
  if (ppNVar2 != (this->OuterTemplateParams).Inline) {
    free(ppNVar2);
  }
  ppNVar2 = (this->Subs).First;
  if (ppNVar2 != (this->Subs).Inline) {
    free(ppNVar2);
  }
  ppNVar2 = (this->Names).First;
  if (ppNVar2 != (this->Names).Inline) {
    free(ppNVar2);
  }
  return this;
}

