package crypto.xmss

import java.math.BigInteger
import java.nio.charset.StandardCharsets
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.SecureRandom
import java.security.Security
import java.security.Signature
import java.security.spec.X509EncodedKeySpec
import java.util.Date
import org.bouncycastle.asn1.nist.NISTObjectIdentifiers
import org.bouncycastle.asn1.x500.X500Name
import org.bouncycastle.asn1.x509.AlgorithmIdentifier
import org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder
import org.bouncycastle.cms.CMSProcessableByteArray
import org.bouncycastle.cms.CMSSignedDataGenerator
import org.bouncycastle.cms.jcajce.JcaSimpleSignerInfoGeneratorBuilder
import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.operator.DefaultSignatureAlgorithmIdentifierFinder
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder
import org.bouncycastle.pqc.crypto.xmss.XMSS
import org.bouncycastle.pqc.crypto.xmss.XMSSKeyGenerationParameters
import org.bouncycastle.pqc.crypto.xmss.XMSSKeyPairGenerator
import org.bouncycastle.pqc.crypto.xmss.XMSSParameters
import org.bouncycastle.pqc.crypto.xmss.XMSSPrivateKeyParameters
import org.bouncycastle.pqc.crypto.xmss.XMSSPublicKeyParameters
import org.bouncycastle.pqc.crypto.xmss.XMSSSigner
import org.bouncycastle.pqc.jcajce.interfaces.XMSSPrivateKey
import org.bouncycastle.pqc.jcajce.provider.BouncyCastlePQCProvider
import org.bouncycastle.pqc.jcajce.spec.XMSSParameterSpec

object XmssSamples {
  private val message: Array[Byte] = "sample message".getBytes(StandardCharsets.UTF_8)

  def xmssWithJcaBouncyCastlePqcProvider(): Boolean = {
    Security.addProvider(new BouncyCastlePQCProvider())
    val keyPairGenerator = KeyPairGenerator.getInstance("XMSS", "BCPQC")
    keyPairGenerator.initialize(new XMSSParameterSpec(10, XMSSParameterSpec.SHA256), new SecureRandom())
    val keyPair = keyPairGenerator.generateKeyPair()
    val signer = Signature.getInstance("XMSS", "BCPQC")
    signer.initSign(keyPair.getPrivate)
    signer.update(message)
    val signature = signer.sign()

    val keyFactory = KeyFactory.getInstance("XMSS", "BCPQC")
    val publicKey = keyFactory.generatePublic(new X509EncodedKeySpec(keyPair.getPublic.getEncoded))
    val verifier = Signature.getInstance("XMSS", "BCPQC")
    verifier.initVerify(publicKey)
    verifier.update(message)
    verifier.verify(signature)
  }

  def xmssWithJcaPrehashSignature(): Array[Byte] = {
    Security.addProvider(new BouncyCastlePQCProvider())
    val keyPairGenerator = KeyPairGenerator.getInstance("XMSS", "BCPQC")
    keyPairGenerator.initialize(XMSSParameterSpec.SHA2_10_256, new SecureRandom())
    val keyPair = keyPairGenerator.generateKeyPair()
    val signer = Signature.getInstance("SHA256withXMSS", "BCPQC")
    signer.initSign(keyPair.getPrivate)
    signer.update(message)
    signer.sign()
  }

  def xmssWithJcaKeyShards(): Long = {
    Security.addProvider(new BouncyCastlePQCProvider())
    val keyPairGenerator = KeyPairGenerator.getInstance("XMSS", "BCPQC")
    keyPairGenerator.initialize(new XMSSParameterSpec(10, XMSSParameterSpec.SHAKE256))
    val keyPair = keyPairGenerator.generateKeyPair()
    val privateKey = keyPair.getPrivate.asInstanceOf[XMSSPrivateKey]
    val shard = privateKey.extractKeyShard(16)
    val signer = Signature.getInstance("XMSS-SHAKE256", "BCPQC")
    signer.initSign(shard)
    signer.update(message)
    signer.sign()
    privateKey.getUsagesRemaining
  }

  def xmssWithBouncyCastleLightweight(): Boolean = {
    val keyPairGenerator = new XMSSKeyPairGenerator()
    keyPairGenerator.init(new XMSSKeyGenerationParameters(new XMSSParameters(10, new SHA256Digest()), new SecureRandom()))
    val keyPair = keyPairGenerator.generateKeyPair()

    val signer = new XMSSSigner()
    signer.init(true, keyPair.getPrivate)
    val signature = signer.generateSignature(message)
    val updatedPrivateKey = signer.getUpdatedPrivateKey.asInstanceOf[XMSSPrivateKeyParameters]
    println(s"XMSS signatures left: ${updatedPrivateKey.getUsagesRemaining}")

    val verifier = new XMSSSigner()
    verifier.init(false, keyPair.getPublic.asInstanceOf[XMSSPublicKeyParameters])
    verifier.verifySignature(message, signature)
  }

  def xmssWithBouncyCastleXmssEngine(): Boolean = {
    val xmss = new XMSS(new XMSSParameters(10, NISTObjectIdentifiers.id_sha256), new SecureRandom())
    xmss.generateKeys()
    val signature = xmss.sign(message)
    val publicKey = xmss.exportPublicKey().toByteArray
    xmss.verifySignature(message, signature, publicKey)
  }

  def xmssWithBouncyCastleCertificateSigner(): Array[Byte] = {
    Security.addProvider(new BouncyCastlePQCProvider())
    val keyPairGenerator = KeyPairGenerator.getInstance("XMSS", "BCPQC")
    keyPairGenerator.initialize(XMSSParameterSpec.SHA2_10_256)
    val keyPair = keyPairGenerator.generateKeyPair()
    val contentSigner = new JcaContentSignerBuilder("SHA256withXMSS").setProvider("BCPQC").build(keyPair.getPrivate)
    val name = new X500Name("CN=Sample XMSS Certificate")
    val notBefore = new Date()
    val notAfter = new Date(notBefore.getTime + 365L * 24 * 60 * 60 * 1000)
    val certificate = new JcaX509v3CertificateBuilder(name, BigInteger.ONE, notBefore, notAfter, name, keyPair.getPublic)
      .build(contentSigner)
    certificate.getEncoded
  }

  def xmssWithBouncyCastleCmsSignedData(): Array[Byte] = {
    Security.addProvider(new BouncyCastlePQCProvider())
    val keyPairGenerator = KeyPairGenerator.getInstance("XMSS", "BCPQC")
    keyPairGenerator.initialize(XMSSParameterSpec.SHA2_10_256)
    val keyPair = keyPairGenerator.generateKeyPair()
    val keyIdentifier = new JcaX509ExtensionUtils().createSubjectKeyIdentifier(keyPair.getPublic).getKeyIdentifier
    val generator = new CMSSignedDataGenerator()
    generator.addSignerInfoGenerator(
      new JcaSimpleSignerInfoGeneratorBuilder()
        .setContentDigest(new AlgorithmIdentifier(NISTObjectIdentifiers.id_sha256))
        .build("SHA256withXMSS", keyPair.getPrivate, keyIdentifier)
    )
    generator.generate(new CMSProcessableByteArray(message), true).getEncoded
  }

  def xmssWithBouncyCastleAlgorithmIdentifierFinder(): String = {
    val algorithmIdentifier = new DefaultSignatureAlgorithmIdentifierFinder().find("XMSS-SHA256")
    algorithmIdentifier.getAlgorithm.getId
  }
}
