package crypto.desede

import java.io.ByteArrayOutputStream
import java.io.StringWriter
import java.nio.charset.StandardCharsets
import java.security.AlgorithmParameters
import java.security.Key
import java.security.KeyPair
import java.security.SecureRandom
import java.security.Security
import java.security.cert.X509Certificate
import java.util.Date
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.Mac
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.DESedeKeySpec
import javax.crypto.spec.IvParameterSpec
import javax.crypto.spec.PBEKeySpec
import javax.crypto.spec.PBEParameterSpec
import javax.crypto.spec.SecretKeySpec
import org.apache.shiro.crypto.cipher.DefaultBlockCipherService
import org.apache.shiro.crypto.cipher.OperationMode
import org.apache.shiro.crypto.cipher.PaddingScheme
import org.apache.xml.security.Init
import org.apache.xml.security.encryption.XMLCipher
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers
import org.bouncycastle.bcpg.SymmetricKeyAlgorithmTags
import org.bouncycastle.cms.CMSAlgorithm
import org.bouncycastle.cms.CMSEnvelopedDataGenerator
import org.bouncycastle.cms.CMSProcessableByteArray
import org.bouncycastle.cms.jcajce.JceCMSContentEncryptorBuilder
import org.bouncycastle.cms.jcajce.JceKeyTransRecipientInfoGenerator
import org.bouncycastle.crypto.KeyGenerationParameters
import org.bouncycastle.crypto.engines.DESedeEngine
import org.bouncycastle.crypto.engines.DESedeWrapEngine
import org.bouncycastle.crypto.generators.DESedeKeyGenerator
import org.bouncycastle.crypto.macs.CMac
import org.bouncycastle.crypto.modes.CBCBlockCipher
import org.bouncycastle.crypto.paddings.PKCS7Padding
import org.bouncycastle.crypto.paddings.PaddedBufferedBlockCipher
import org.bouncycastle.crypto.params.DESedeParameters
import org.bouncycastle.crypto.params.ParametersWithIV
import org.bouncycastle.jce.provider.BouncyCastleProvider
import org.bouncycastle.openpgp.PGPEncryptedDataGenerator
import org.bouncycastle.openpgp.PGPLiteralData
import org.bouncycastle.openpgp.PGPLiteralDataGenerator
import org.bouncycastle.openpgp.operator.bc.BcPBEKeyEncryptionMethodGenerator
import org.bouncycastle.openpgp.operator.bc.BcPGPDataEncryptorBuilder
import org.bouncycastle.openpgp.operator.jcajce.JcePBEKeyEncryptionMethodGenerator
import org.bouncycastle.openpgp.operator.jcajce.JcePGPDataEncryptorBuilder
import org.bouncycastle.openssl.PKCS8Generator
import org.bouncycastle.openssl.jcajce.JcaPEMWriter
import org.bouncycastle.openssl.jcajce.JcaPKCS8Generator
import org.bouncycastle.openssl.jcajce.JceOpenSSLPKCS8EncryptorBuilder
import org.bouncycastle.openssl.jcajce.JcePEMEncryptorBuilder
import org.bouncycastle.pkcs.jcajce.JcaPKCS8EncryptedPrivateKeyInfoBuilder
import org.bouncycastle.pkcs.jcajce.JcePKCSPBEOutputEncryptorBuilder
import org.jasypt.encryption.pbe.StandardPBEStringEncryptor
import org.jasypt.util.text.StrongTextEncryptor
import org.w3c.dom.Document
import org.w3c.dom.Element

object DesEdeSamples {
  private val plaintext: Array[Byte] = "sample plaintext".getBytes(StandardCharsets.UTF_8)

  private def randomBytes(length: Int): Array[Byte] = {
    val bytes = new Array[Byte](length)
    new SecureRandom().nextBytes(bytes)
    bytes
  }

  def desedeWithJcaKeyGenerator(): Unit = {
    val keyGenerator = KeyGenerator.getInstance("DESede")
    keyGenerator.init(168)
    val key = keyGenerator.generateKey()
    val cipher = Cipher.getInstance("DESede/CBC/PKCS5Padding")
    cipher.init(Cipher.ENCRYPT_MODE, key)
    val parameters = AlgorithmParameters.getInstance("DESede")
    parameters.init(new IvParameterSpec(cipher.getIV))
    cipher.doFinal(plaintext)
  }

  def desedeWithJcaSecretKeyFactory(): Unit = {
    val keySpec = new DESedeKeySpec(randomBytes(24))
    val key = SecretKeyFactory.getInstance("DESede").generateSecret(keySpec)
    val cipher = Cipher.getInstance("DESede/ECB/PKCS5Padding")
    cipher.init(Cipher.ENCRYPT_MODE, key)
    cipher.doFinal(plaintext)
  }

  def desedeWithJcaTripleDesAlias(): Unit = {
    val key = new SecretKeySpec(randomBytes(24), "TripleDES")
    val cipher = Cipher.getInstance("TripleDES/CBC/PKCS5Padding")
    cipher.init(Cipher.ENCRYPT_MODE, key, new IvParameterSpec(randomBytes(8)))
    cipher.doFinal(plaintext)
  }

  def desedeWithJcaPasswordBasedEncryption(): Unit = {
    val keySpec = new PBEKeySpec("sample-password".toCharArray)
    val key = SecretKeyFactory.getInstance("PBEWithSHA1AndDESede").generateSecret(keySpec)
    val cipher = Cipher.getInstance("PBEWithSHA1AndDESede")
    cipher.init(Cipher.ENCRYPT_MODE, key, new PBEParameterSpec(randomBytes(8), 10000))
    cipher.doFinal(plaintext)
  }

  def desedeKeyWrapWithJca(keyToWrap: SecretKeySpec): Unit = {
    val keyGenerator = KeyGenerator.getInstance("DESede")
    keyGenerator.init(168)
    val keyEncryptionKey = keyGenerator.generateKey()
    val cipher = Cipher.getInstance("DESedeWrap")
    cipher.init(Cipher.WRAP_MODE, keyEncryptionKey)
    cipher.wrap(keyToWrap)
  }

  def desedeWithBouncyCastleProvider(): Unit = {
    Security.addProvider(new BouncyCastleProvider())
    val keyGenerator = KeyGenerator.getInstance("DESede", "BC")
    keyGenerator.init(192)
    val key = keyGenerator.generateKey()
    val cipher = Cipher.getInstance("DESede/CBC/PKCS7Padding", "BC")
    cipher.init(Cipher.ENCRYPT_MODE, key)
    cipher.doFinal(plaintext)
    val mac = Mac.getInstance("DESedeCMAC", "BC")
    mac.init(key)
    mac.doFinal(plaintext)
  }

  def desedePasswordBasedEncryptionWithBouncyCastleProvider(): Unit = {
    Security.addProvider(new BouncyCastleProvider())
    val keySpec = new PBEKeySpec("sample-password".toCharArray, randomBytes(16), 10000)
    val keyFactory = SecretKeyFactory.getInstance("PBEWithSHAAnd3-KeyTripleDES-CBC", "BC")
    val key = keyFactory.generateSecret(keySpec)
    val cipher = Cipher.getInstance("PBEWithSHAAnd3-KeyTripleDES-CBC", "BC")
    cipher.init(Cipher.ENCRYPT_MODE, key)
    cipher.doFinal(plaintext)
  }

  def desedeWithBouncyCastleLightweight(): Unit = {
    val keyGenerator = new DESedeKeyGenerator()
    keyGenerator.init(new KeyGenerationParameters(new SecureRandom(), 192))
    val key = keyGenerator.generateKey()
    val cipher = new PaddedBufferedBlockCipher(CBCBlockCipher.newInstance(new DESedeEngine()), new PKCS7Padding())
    cipher.init(true, new ParametersWithIV(new DESedeParameters(key), randomBytes(8)))
    val output = new Array[Byte](cipher.getOutputSize(plaintext.length))
    val length = cipher.processBytes(plaintext, 0, plaintext.length, output, 0)
    cipher.doFinal(output, length)
  }

  def desedeCmacWithBouncyCastleLightweight(): Unit = {
    val mac = new CMac(new DESedeEngine())
    mac.init(new DESedeParameters(randomBytes(24)))
    mac.update(plaintext, 0, plaintext.length)
    val output = new Array[Byte](mac.getMacSize)
    mac.doFinal(output, 0)
  }

  def desedeKeyWrapWithBouncyCastleLightweight(keyToWrap: Array[Byte]): Unit = {
    val wrapEngine = new DESedeWrapEngine()
    wrapEngine.init(true, new ParametersWithIV(new DESedeParameters(randomBytes(24)), randomBytes(8)))
    wrapEngine.wrap(keyToWrap, 0, keyToWrap.length)
  }

  def desedeWithBouncyCastleOpenPgpJca(passphrase: Array[Char]): Unit = {
    Security.addProvider(new BouncyCastleProvider())
    val encryptorBuilder = new JcePGPDataEncryptorBuilder(SymmetricKeyAlgorithmTags.TRIPLE_DES)
      .setWithIntegrityPacket(true)
      .setSecureRandom(new SecureRandom())
      .setProvider("BC")
    val generator = new PGPEncryptedDataGenerator(encryptorBuilder)
    generator.addMethod(new JcePBEKeyEncryptionMethodGenerator(passphrase).setProvider("BC"))
    writeLiteralData(generator)
  }

  def desedeWithBouncyCastleOpenPgpLightweight(passphrase: Array[Char]): Unit = {
    val encryptorBuilder = new BcPGPDataEncryptorBuilder(SymmetricKeyAlgorithmTags.TRIPLE_DES)
      .setWithIntegrityPacket(true)
      .setSecureRandom(new SecureRandom())
    val generator = new PGPEncryptedDataGenerator(encryptorBuilder)
    generator.addMethod(new BcPBEKeyEncryptionMethodGenerator(passphrase))
    writeLiteralData(generator)
  }

  private def writeLiteralData(generator: PGPEncryptedDataGenerator): Array[Byte] = {
    val result = new ByteArrayOutputStream()
    val encrypted = generator.open(result, new Array[Byte](4096))
    try {
      val literal = new PGPLiteralDataGenerator().open(encrypted, PGPLiteralData.BINARY, "payload", new Date(), new Array[Byte](4096))
      try {
        literal.write(plaintext)
      } finally {
        literal.close()
      }
    } finally {
      encrypted.close()
    }
    result.toByteArray
  }

  def desedeWithBouncyCastleCms(recipient: X509Certificate): Unit = {
    Security.addProvider(new BouncyCastleProvider())
    val generator = new CMSEnvelopedDataGenerator()
    generator.addRecipientInfoGenerator(new JceKeyTransRecipientInfoGenerator(recipient).setProvider("BC"))
    val contentEncryptor = new JceCMSContentEncryptorBuilder(CMSAlgorithm.DES_EDE3_CBC)
      .setProvider("BC")
      .build()
    generator.generate(new CMSProcessableByteArray(plaintext), contentEncryptor).getEncoded
  }

  def desedeWithBouncyCastlePemEncryptor(keyPair: KeyPair, password: Array[Char]): Unit = {
    Security.addProvider(new BouncyCastleProvider())
    val encryptor = new JcePEMEncryptorBuilder("DES-EDE3-CBC")
      .setProvider("BC")
      .build(password)
    val pem = new StringWriter()
    val writer = new JcaPEMWriter(pem)
    try {
      writer.writeObject(keyPair.getPrivate, encryptor)
    } finally {
      writer.close()
    }
  }

  def desedeWithBouncyCastlePkcs8Encryptor(keyPair: KeyPair, password: Array[Char]): Unit = {
    Security.addProvider(new BouncyCastleProvider())
    val encryptor = new JceOpenSSLPKCS8EncryptorBuilder(PKCS8Generator.DES3_CBC)
      .setProvider("BC")
      .setPassword(password)
      .build()
    val pem = new StringWriter()
    val writer = new JcaPEMWriter(pem)
    try {
      writer.writeObject(new JcaPKCS8Generator(keyPair.getPrivate, encryptor))
    } finally {
      writer.close()
    }
  }

  def desedeWithBouncyCastlePkcs12PbeEncryptor(keyPair: KeyPair, password: Array[Char]): Unit = {
    Security.addProvider(new BouncyCastleProvider())
    val encryptor = new JcePKCSPBEOutputEncryptorBuilder(PKCSObjectIdentifiers.pbeWithSHAAnd3_KeyTripleDES_CBC)
      .setProvider("BC")
      .build(password)
    new JcaPKCS8EncryptedPrivateKeyInfoBuilder(keyPair.getPrivate).build(encryptor).getEncoded
  }

  def desedeWithJasyptStandardPbeEncryptor(): Unit = {
    val encryptor = new StandardPBEStringEncryptor()
    encryptor.setAlgorithm("PBEWithMD5AndTripleDES")
    encryptor.setPassword("sample-password")
    encryptor.encrypt("sample plaintext")
  }

  def desedeWithJasyptStrongTextEncryptor(): Unit = {
    val encryptor = new StrongTextEncryptor()
    encryptor.setPassword("sample-password")
    encryptor.encrypt("sample plaintext")
  }

  def desedeWithApacheShiro(): Unit = {
    val cipherService = new DefaultBlockCipherService("DESede")
    cipherService.setKeySize(168)
    cipherService.setInitializationVectorSize(64)
    cipherService.setMode(OperationMode.CBC)
    cipherService.setPaddingScheme(PaddingScheme.PKCS5)
    val key = cipherService.generateNewKey(168)
    cipherService.encrypt(plaintext, key.getEncoded).toBase64
  }

  def desedeWithApacheSantuarioXmlEncryption(document: Document, element: Element, key: Key): Unit = {
    Init.init()
    val xmlCipher = XMLCipher.getInstance(XMLCipher.TRIPLEDES)
    xmlCipher.init(XMLCipher.ENCRYPT_MODE, key)
    xmlCipher.doFinal(document, element, true)
  }
}
