"""The actual shared File-byte reader and SDK-content adapter; no real user files are opened."""
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from integrations import cc_desk


@unittest.skipUnless(shutil.which('node'), 'Node File/WebCrypto is required')
class DeskAttachmentTests(unittest.TestCase):
    def js(self, body):
        script="import assert from 'node:assert/strict';\nimport {createHash} from 'node:crypto';\n"
        script+='import {readAttachment,attachmentBytes,MAX_ATTACHMENT_BYTES} from '+json.dumps((cc_desk.RESOURCE/'red_magic_attachment.mjs').as_uri())+';\n'
        script+='import {checkedAttachment,modelInputContent} from '+json.dumps((cc_desk.RESOURCE/'red_magic_transcript.mjs').as_uri())+';\n'
        script+=body
        result=subprocess.run(['node','--input-type=module','-e',script],capture_output=True,text=True,timeout=15)
        self.assertEqual(result.returncode,0,result.stderr[-4000:])

    def test_explicit_file_preserves_text_bytes_hash_and_sdk_content(self):
        self.js(r'''
        const original=Buffer.from('\ufeff中文附件\n第二行🧭'.replaceAll('\\n','\n').replace('\\ufeff','\ufeff'),'utf8');
        const item=await readAttachment(new File([original],'说明.txt',{type:'text/plain'}));
        assert.equal(item.bytes,original.length);assert.equal(item.sha256,createHash('sha256').update(original).digest('hex'));
        assert.deepEqual(Buffer.from(attachmentBytes(item)),original);assert.deepEqual(checkedAttachment(item),item);
        const content=modelInputContent('请看附件',item);assert.equal(content[0].text,'请看附件');assert.ok(content[1].text.endsWith(original.toString('utf8')));
        assert.equal(modelInputContent('普通路径 "/tmp/example.txt"'), '普通路径 "/tmp/example.txt"');
        ''')

    def test_supported_image_bytes_are_the_same_sdk_base64(self):
        self.js(r'''
        const examples=[['image/png','png','89504e470d0a1a0a00000000'],['image/jpeg','jpg','ffd8ffe000001234'],['image/gif','gif','47494638396100000000'],['image/webp','webp','524946460000000057454250']];
        for(const [mime,extension,hex] of examples){const bytes=Buffer.from(hex,'hex');const item=await readAttachment(new File([bytes],'image.'+extension,{type:mime}));const content=modelInputContent('看图片',item);assert.equal(content[1].type,'image');assert.equal(content[1].source.data,item.data_base64);assert.equal(content[1].source.media_type,mime);assert.deepEqual(Buffer.from(content[1].source.data,'base64'),bytes);}
        ''')

    def test_exact_limit_and_reject_oversize_without_read(self):
        self.js(r'''
        const good=await readAttachment(new File(['a'.repeat(MAX_ATTACHMENT_BYTES)],'max.txt',{type:'text/plain'}));assert.equal(good.bytes,98304);
        let reads=0;const file=new File(['x'.repeat(MAX_ATTACHMENT_BYTES+1)],'large.txt',{type:'text/plain'});file.arrayBuffer=async()=>{reads++;throw new Error('must not read');};
        await assert.rejects(readAttachment(file));assert.equal(reads,0);
        ''')

    def test_format_utf8_name_and_metadata_conflicts_rejected(self):
        self.js(r'''
        for(const file of [new File(['text'],'fake.png',{type:'image/png'}),new File([Uint8Array.from([255,254])],'invalid.txt',{type:'text/plain'}),new File(['x'],'archive.zip',{type:'application/zip'}),new File(['x'],'../secret.txt',{type:'text/plain'}),new File(['x'],'misleading\u202Etxt',{type:'text/plain'})])await assert.rejects(readAttachment(file));
        const good=await readAttachment(new File(['actual'],'ok.md',{type:'text/markdown'}));
        for(const bad of [{...good,bytes:2},{...good,sha256:'0'.repeat(64)},{...good,data_base64:good.data_base64+'\n'},{...good,password:'extra'},{...good,mime:'text/html'}])assert.throws(()=>checkedAttachment(bad));
        ''')

    def test_empty_mime_supported_extension_and_unknown_refused(self):
        self.js(r'''
        assert.equal((await readAttachment(new File(['{"x":1}'],'data.json'))).mime,'application/json');
        await assert.rejects(readAttachment(new File(['hello'],'unknown.bin')));
        assert.throws(()=>attachmentBytes({path:'/tmp/selected-file.txt'}));
        ''')


if __name__=='__main__':unittest.main()
