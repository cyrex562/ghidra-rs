
/* (anonymous namespace)::itanium_demangle::Node* (anonymous
   namespace)::itanium_demangle::AbstractManglingParser<(anonymous
   namespace)::itanium_demangle::ManglingParser<(anonymous namespace)::DefaultAllocator>, (anonymous
   namespace)::DefaultAllocator>::make<(anonymous namespace)::itanium_demangle::EnableIfAttr,
   (anonymous namespace)::itanium_demangle::NodeArray>((anonymous
   namespace)::itanium_demangle::NodeArray&&) */

Node * __thiscall
(anonymous_namespace)::itanium_demangle::
AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,(anonymous_namespace)::DefaultAllocator>
::
make<(anonymous_namespace)::itanium_demangle::EnableIfAttr,(anonymous_namespace)::itanium_demangle::NodeArray>
          (AbstractManglingParser<(anonymous_namespace)::itanium_demangle::ManglingParser<(anonymous_namespace)::DefaultAllocator>,(anonymous_namespace)::DefaultAllocator>
           *this,NodeArray *param_1)

{
  undefined8 *puVar1;
  Node *pNVar2;
  long lVar3;
  void *pvVar4;
  undefined8 uVar5;
  undefined8 uVar6;
  
  pvVar4 = *(void **)(this + 0x1328);
  lVar3 = *(long *)((long)pvVar4 + 8);
  puVar1 = pvVar4;
  if (lVar3 - 0xfd0U < 0xfffffffffffff00f || lVar3 == -0x21) {
    puVar1 = _malloc(0x1000);
    if (puVar1 == (void *)0x0) {
                    /* WARNING: Subroutine does not return */
      std::terminate();
    }
    lVar3 = 0;
    *puVar1 = pvVar4;
    puVar1[1] = 0;
    *(undefined8 **)(this + 0x1328) = puVar1;
  }
  *(long *)((long)puVar1 + 8) = lVar3 + 0x20;
  pNVar2 = (Node *)((long)puVar1 + lVar3 + 0x10);
  *(undefined ***)pNVar2 = &PTR_hasRHSComponentSlow_10002e640;
  *(undefined1 *)((long)puVar1 + lVar3 + 0x18) = 10;
  uVar6 = *(undefined8 *)(param_1 + 8);
  uVar5 = *(undefined8 *)param_1;
  *(ushort *)((long)puVar1 + lVar3 + 0x19) =
       *(ushort *)((long)puVar1 + lVar3 + 0x19) & 0xf000 | 0x540;
  *(undefined8 *)((long)puVar1 + lVar3 + 0x28) = uVar6;
  *(undefined8 *)((long)puVar1 + lVar3 + 0x20) = uVar5;
  return pNVar2;
}

