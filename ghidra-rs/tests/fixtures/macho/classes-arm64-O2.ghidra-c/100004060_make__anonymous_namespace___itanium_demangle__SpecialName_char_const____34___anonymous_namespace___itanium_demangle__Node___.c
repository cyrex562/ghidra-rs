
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
  undefined8 *puVar1;
  size_t sVar2;
  long lVar3;
  Node *pNVar4;
  Node *pNVar5;
  void *pvVar6;
  
  pvVar6 = *(void **)(this + 0x1328);
  lVar3 = *(long *)((long)pvVar6 + 8);
  puVar1 = pvVar6;
  if (lVar3 - 0xfc0U < 0xfffffffffffff00f || lVar3 == -0x31) {
    puVar1 = _malloc(0x1000);
    if (puVar1 == (void *)0x0) {
                    /* WARNING: Subroutine does not return */
      std::terminate();
    }
    lVar3 = 0;
    *puVar1 = pvVar6;
    puVar1[1] = 0;
    *(undefined8 **)(this + 0x1328) = puVar1;
  }
  *(long *)((long)puVar1 + 8) = lVar3 + 0x30;
  sVar2 = _strlen(param_1);
  pNVar5 = (Node *)((long)puVar1 + lVar3 + 0x10);
  *(undefined ***)pNVar5 = &PTR_hasRHSComponentSlow_10002c2d8;
  pNVar4 = *param_2;
  *(undefined1 *)((long)puVar1 + lVar3 + 0x18) = 0x15;
  *(ushort *)((long)puVar1 + lVar3 + 0x19) =
       *(ushort *)((long)puVar1 + lVar3 + 0x19) & 0xf000 | 0x540;
  *(char **)((long)puVar1 + lVar3 + 0x20) = param_1;
  *(size_t *)((long)puVar1 + lVar3 + 0x28) = sVar2;
  *(Node **)((long)puVar1 + lVar3 + 0x30) = pNVar4;
  return pNVar5;
}

