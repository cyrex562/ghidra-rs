
/* DWARF original prototype: void
   ~AbstractManglingParser(AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
   * this) */

void __thiscall
anon_unknown.dwarf_34aa::itanium_demangle::
AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
::~AbstractManglingParser
          (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,_(anonymous_namespace)::DefaultAllocator>
           *this)

{
  DefaultAllocator *pDVar1;
  DefaultAllocator *pDVar2;
  BlockMeta *__ptr;
  ForwardTemplateReference **__ptr_00;
  PODSmallVector<(anonymous_namespace)::itanium_demangle::Node_*,_8UL> **__ptr_01;
  Node **ppNVar3;
  BlockMeta *pBVar4;
  
  pDVar1 = &this->ASTAllocator;
  __ptr = (this->ASTAllocator).Alloc.BlockList;
  while (__ptr != (BlockMeta *)0x0) {
    while( true ) {
      pBVar4 = __ptr->Next;
      (this->ASTAllocator).Alloc.BlockList = pBVar4;
      if (__ptr != (BlockMeta *)pDVar1) break;
      __ptr = pBVar4;
      if (pBVar4 == (BlockMeta *)0x0) goto LAB_0101ba58;
    }
                    /* Unresolved local var: BlockMeta * Tmp@[???] */
    free(__ptr);
    __ptr = (this->ASTAllocator).Alloc.BlockList;
  }
LAB_0101ba58:
  __ptr_00 = (this->ForwardTemplateRefs).First;
  (pDVar1->Alloc).InitialBuffer[0] = '\0';
  (pDVar1->Alloc).InitialBuffer[1] = '\0';
  (pDVar1->Alloc).InitialBuffer[2] = '\0';
  (pDVar1->Alloc).InitialBuffer[3] = '\0';
  (pDVar1->Alloc).InitialBuffer[4] = '\0';
  (pDVar1->Alloc).InitialBuffer[5] = '\0';
  (pDVar1->Alloc).InitialBuffer[6] = '\0';
  (pDVar1->Alloc).InitialBuffer[7] = '\0';
  pDVar2 = &this->ASTAllocator;
  (pDVar2->Alloc).InitialBuffer[8] = '\0';
  (pDVar2->Alloc).InitialBuffer[9] = '\0';
  (pDVar2->Alloc).InitialBuffer[10] = '\0';
  (pDVar2->Alloc).InitialBuffer[0xb] = '\0';
  (pDVar2->Alloc).InitialBuffer[0xc] = '\0';
  (pDVar2->Alloc).InitialBuffer[0xd] = '\0';
  (pDVar2->Alloc).InitialBuffer[0xe] = '\0';
  (pDVar2->Alloc).InitialBuffer[0xf] = '\0';
  (this->ASTAllocator).Alloc.BlockList = (BlockMeta *)pDVar1;
  if (__ptr_00 != (this->ForwardTemplateRefs).Inline) {
    free(__ptr_00);
  }
  __ptr_01 = (this->TemplateParams).First;
  if (__ptr_01 != (this->TemplateParams).Inline) {
    free(__ptr_01);
  }
  ppNVar3 = (this->OuterTemplateParams).First;
  if (ppNVar3 != (this->OuterTemplateParams).Inline) {
    free(ppNVar3);
  }
  ppNVar3 = (this->Subs).First;
  if (ppNVar3 != (this->Subs).Inline) {
    free(ppNVar3);
  }
  ppNVar3 = (this->Names).First;
  if (ppNVar3 == (this->Names).Inline) {
    return;
  }
  free(ppNVar3);
  return;
}

