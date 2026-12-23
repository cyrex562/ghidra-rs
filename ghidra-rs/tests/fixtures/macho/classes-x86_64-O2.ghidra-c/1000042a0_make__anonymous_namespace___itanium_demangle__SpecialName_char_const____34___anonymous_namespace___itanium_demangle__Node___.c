
/* (anonymous namespace)::itanium_demangle::Node* (anonymous
   namespace)::itanium_demangle::AbstractManglingParser<(anonymous
   namespace)::itanium_demangle::ManglingParser<(anonymous namespace)::DefaultAllocator>, (anonymous
   namespace)::DefaultAllocator>::make<(anonymous namespace)::itanium_demangle::SpecialName, char
   const (&) [34], (anonymous namespace)::itanium_demangle::Node*&>(char const (&) [34], (anonymous
   namespace)::itanium_demangle::Node*&) */

Node * __thiscall
(anonymous_namespace)::itanium_demangle::
AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,(anonymous_namespace)::DefaultAllocator>
::
make<(anonymous_namespace)::itanium_demangle::SpecialName,char_const(&)[34],(anonymous_namespace)::itanium_demangle::Node*&>
          (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,(anonymous_namespace)::DefaultAllocator>
           *this,char *param_1,Node **param_2)

{
  long *plVar1;
  Node *pNVar2;
  long *plVar3;
  size_t sVar4;
  long lVar5;
  
  plVar1 = *(long **)(this + 0x1330);
  lVar5 = plVar1[1];
  plVar3 = plVar1;
  if (lVar5 - 0xfc0U < 0xfffffffffffff010) {
    plVar3 = _malloc(0x1000);
    if (plVar3 == (long *)0x0) {
                    /* WARNING: Subroutine does not return */
      std::terminate();
    }
    *plVar3 = (long)plVar1;
    plVar3[1] = 0;
    *(long **)(this + 0x1330) = plVar3;
    lVar5 = 0;
  }
  plVar3[1] = lVar5 + 0x30;
  sVar4 = _strlen(param_1);
  pNVar2 = *param_2;
  *(undefined1 *)((long)plVar3 + lVar5 + 0x18) = 0x15;
  *(ushort *)((long)plVar3 + lVar5 + 0x19) =
       *(ushort *)((long)plVar3 + lVar5 + 0x19) & 0xf000 | 0x540;
  *(undefined ***)((long)plVar3 + lVar5 + 0x10) = &PTR_hasRHSComponentSlow_1000232e0;
  *(char **)((long)plVar3 + lVar5 + 0x20) = param_1;
  *(size_t *)((long)plVar3 + lVar5 + 0x28) = sVar4;
  *(Node **)((long)plVar3 + lVar5 + 0x30) = pNVar2;
  return (Node *)((long)plVar3 + lVar5 + 0x10);
}

